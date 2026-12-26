/*
 * Regression test for Hunt-16 P6C unlocked P1/P2 fixes:
 *   - H16P-3 (src/misc.cpp): CoWaitForMultipleHandles unprobed & post-callback *index,
 *     fsctl_via_nt post-hook raw *r write and guest iop->Information read.
 *   - SIB-H16HC-3 (src/p3_nobuiltin_c.cpp): Chakra/JSRT JsRuntimeObj/JsContextObj
 *     pinning across JsMemoryAllocationCallback, JsNativeFunction, and serialized
 *     script callbacks vs re-entrant JsSetCurrentContext(NULL) + JsDisposeRuntime.
 *   - H16P-6 (src/p3_nobuiltin_c.cpp): post-AppCall tt_poke out-params across
 *     JsMemoryAllocationCallback and iterator-invalidation UAF in
 *     JsGetOwnPropertyDescriptor / JsGetOwnPropertyNames.
 *   - H16P-24 (src/p3_nobuiltin_c.cpp): SEH unwind cleanup of JsRtPin and
 *     heap-guarded STL/ArrayBuffer allocations across guest AppCalls.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_failures++; \
    } \
} while (0)

/* ---- Watchdog thread (never hang) ---- */
static volatile LONG g_wd_done = 0;
static HANDLE g_wd_ev = NULL;
static const char *volatile g_wd_stage = "init";

static DWORD WINAPI watchdog_proc(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- Thread-local VEH + setjmp helper ---- */
#define TEST_SEH_CODE 0xE0161440u
static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    jmp_buf jb;
    volatile LONG armed;
    volatile int catch_av;
    volatile DWORD caught;
} SehCtx;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehCtx *ctx = (SehCtx *)TlsGetValue(g_seh_tls);
    if (!ctx || !InterlockedCompareExchange(&ctx->armed, 0, 0) || !ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || (ctx->catch_av && code == EXCEPTION_ACCESS_VIOLATION)) {
        ctx->caught = code;
        InterlockedExchange(&ctx->armed, 0);
        longjmp(ctx->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void protect_ro(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
}

static void protect_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

/* ================================================================== 1. H16P-3a: CoWaitForMultipleHandles */

static void *g_cowait_ro_page = NULL;
static HANDLE g_cowait_ev = NULL;

static VOID CALLBACK apc_protect_index(ULONG_PTR param)
{
    (void)param;
    if (g_cowait_ro_page) protect_ro(g_cowait_ro_page);
}

static VOID CALLBACK apc_protect_and_signal(ULONG_PTR param)
{
    (void)param;
    if (g_cowait_ro_page) protect_ro(g_cowait_ro_page);
    if (g_cowait_ev) SetEvent(g_cowait_ev);
}

static void test_cowait_h16p3(void)
{
    g_wd_stage = "H16P-3a CoWaitForMultipleHandles";
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    if (!ole) return;
    typedef HRESULT (WINAPI *pfn_CoInit)(void *, DWORD);
    typedef void (WINAPI *pfn_CoUninit)(void);
    typedef HRESULT (WINAPI *pfn_CoWait)(DWORD, DWORD, ULONG, const HANDLE *, LPDWORD);
    pfn_CoInit pCoInit = (pfn_CoInit)(void *)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninit pCoUninit = (pfn_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    pfn_CoWait pCoWait = (pfn_CoWait)(void *)GetProcAddress(ole, "CoWaitForMultipleHandles");
    CHECK(pCoInit && pCoUninit && pCoWait, "GetProcAddress ole32 CoInit/CoWait");
    if (!pCoInit || !pCoUninit || !pCoWait) return;

    HRESULT hr = pCoInit(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx MTA: 0x%08lx", (unsigned long)hr);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");

    /* 1a. Unprobed invalid index pointer on hs==NULL, n==0, and valid wait */
    DWORD *bad_idx = (DWORD *)(uintptr_t)0x12340;
    SehCtx sctx;
    memset(&sctx, 0, sizeof sctx);
    TlsSetValue(g_seh_tls, &sctx);

    sctx.catch_av = 1; sctx.caught = 0;
    if (setjmp(sctx.jb) == 0) {
        InterlockedExchange(&sctx.armed, 1);
        hr = pCoWait(0, 0, 1, NULL, bad_idx);
        InterlockedExchange(&sctx.armed, 0);
        CHECK(hr == E_POINTER, "CoWait(hs=NULL, bad_idx) got 0x%08lx want E_POINTER", (unsigned long)hr);
    } else {
        CHECK(0, "CoWait(hs=NULL, bad_idx) raised AV 0x%08lx", (unsigned long)sctx.caught);
    }

    sctx.caught = 0;
    if (setjmp(sctx.jb) == 0) {
        InterlockedExchange(&sctx.armed, 1);
        hr = pCoWait(0, 0, 0, &ev, bad_idx);
        InterlockedExchange(&sctx.armed, 0);
        CHECK(hr == E_POINTER, "CoWait(n=0, bad_idx) got 0x%08lx want E_POINTER", (unsigned long)hr);
    } else {
        CHECK(0, "CoWait(n=0, bad_idx) raised AV 0x%08lx", (unsigned long)sctx.caught);
    }

    sctx.caught = 0;
    if (setjmp(sctx.jb) == 0) {
        InterlockedExchange(&sctx.armed, 1);
        hr = pCoWait(0, 0, 1, &ev, bad_idx);
        InterlockedExchange(&sctx.armed, 0);
        CHECK(hr == E_POINTER, "CoWait(valid, bad_idx) got 0x%08lx want E_POINTER", (unsigned long)hr);
    } else {
        CHECK(0, "CoWait(valid, bad_idx) raised AV 0x%08lx", (unsigned long)sctx.caught);
    }

    /* 1b. Post-APC read-only index page on WAIT_IO_COMPLETION */
    DWORD *idx_page = (DWORD *)alloc_page();
    CHECK(idx_page != NULL, "alloc idx_page");
    if (idx_page) {
        g_cowait_ro_page = idx_page;
        QueueUserAPC(apc_protect_index, GetCurrentThread(), 0);
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            hr = pCoWait(COWAIT_ALERTABLE, 500, 1, &ev, idx_page);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(hr == E_POINTER, "CoWait(APC->RO idx) got 0x%08lx want E_POINTER", (unsigned long)hr);
        } else {
            CHECK(0, "CoWait(APC->RO idx) raised AV 0x%08lx", (unsigned long)sctx.caught);
        }

        /* 1c. Normal signaled wait still writes *index = 0 and returns S_OK */
        protect_rw(idx_page);
        *idx_page = 0xDEADBEEFu;
        SetEvent(ev);
        hr = pCoWait(0, 500, 1, &ev, idx_page);
        CHECK(hr == S_OK && *idx_page == 0, "CoWait normal: hr=0x%08lx idx=%lu",
              (unsigned long)hr, (unsigned long)*idx_page);

        /* 1d. Post-APC read-only index on MTA timeout path */
        ResetEvent(ev);
        g_cowait_ev = NULL;
        QueueUserAPC(apc_protect_and_signal, GetCurrentThread(), 0);
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            hr = pCoWait(COWAIT_ALERTABLE, 500, 1, &ev, idx_page);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(hr == E_POINTER, "CoWait(APC2->RO idx) got 0x%08lx want E_POINTER", (unsigned long)hr);
        } else {
            CHECK(0, "CoWait(APC2->RO idx) raised AV 0x%08lx", (unsigned long)sctx.caught);
        }
        g_cowait_ro_page = NULL;
        VirtualFree(idx_page, 0, MEM_RELEASE);
    }

    TlsSetValue(g_seh_tls, NULL);
    CloseHandle(ev);
    pCoUninit();
}

/* ================================================================== 2. H16P-3b: fsctl_via_nt */

typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

static volatile int g_fsctl_mode = 0;
static void *g_fsctl_r_page = NULL;
static void *g_fsctl_ov_page = NULL;
static volatile LONG g_fsctl_hook_hits = 0;

static LONG WINAPI hook_NtFsControlFile(
    HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
    MY_IOSB *IoStatusBlock, ULONG FsControlCode,
    void *InputBuffer, ULONG InputBufferLength,
    void *OutputBuffer, ULONG OutputBufferLength)
{
    (void)FileHandle; (void)Event; (void)ApcRoutine; (void)ApcContext;
    (void)FsControlCode; (void)InputBuffer; (void)InputBufferLength;
    (void)OutputBuffer; (void)OutputBufferLength;
    InterlockedIncrement(&g_fsctl_hook_hits);
    int mode = g_fsctl_mode;
    if (mode == 1) {
        /* Sync STATUS_SUCCESS, but make *r page READONLY before returning */
        IoStatusBlock->Status = 0;
        IoStatusBlock->Information = 42;
        if (g_fsctl_r_page) protect_ro(g_fsctl_r_page);
        return 0;
    }
    if (mode == 2) {
        /* Overlapped STATUS_SUCCESS, but unmap OVERLAPPED page before returning */
        IoStatusBlock->Status = 0;
        IoStatusBlock->Information = 17;
        if (g_fsctl_ov_page) {
            VirtualFree(g_fsctl_ov_page, 0, MEM_RELEASE);
            g_fsctl_ov_page = NULL;
        }
        return 0;
    }
    if (mode == 3) {
        /* Overlapped STATUS_BUFFER_OVERFLOW warning (0x80000005), unmap OVERLAPPED page */
        IoStatusBlock->Status = (LONG)0x80000005u;
        IoStatusBlock->Information = 23;
        if (g_fsctl_ov_page) {
            VirtualFree(g_fsctl_ov_page, 0, MEM_RELEASE);
            g_fsctl_ov_page = NULL;
        }
        return (LONG)0x80000005u;
    }
    if (mode == 4) {
        /* Overlapped STATUS_PENDING (0x103), make *r page READONLY before returning */
        IoStatusBlock->Status = 0x103;
        IoStatusBlock->Information = 9;
        if (g_fsctl_r_page) protect_ro(g_fsctl_r_page);
        return 0x103;
    }
    /* mode == 5: normal success */
    IoStatusBlock->Status = 0;
    IoStatusBlock->Information = 55;
    return 0;
}

static void test_fsctl_via_nt_h16p3(void)
{
    g_wd_stage = "H16P-3b fsctl_via_nt";
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle ntdll");
    if (!nt) return;
    unsigned char *fn = (unsigned char *)(void *)GetProcAddress(nt, "NtFsControlFile");
    CHECK(fn != NULL, "GetProcAddress NtFsControlFile");
    if (!fn) return;

    unsigned char saved[16];
    memcpy(saved, fn, sizeof saved);
    DWORD old_prot = 0;
    if (!VirtualProtect(fn, sizeof saved, PAGE_EXECUTE_READWRITE, &old_prot)) {
        CHECK(0, "VirtualProtect NtFsControlFile RWX failed err=%lu", (unsigned long)GetLastError());
        return;
    }
#ifdef _WIN64
    /* mov rax, imm64; jmp rax */
    unsigned char patch[12];
    uintptr_t dst = (uintptr_t)(void *)&hook_NtFsControlFile;
    patch[0] = 0x48; patch[1] = 0xB8;
    memcpy(&patch[2], &dst, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;
    memcpy(fn, patch, sizeof patch);
#else
    /* jmp rel32 */
    unsigned char patch[5];
    intptr_t rel = (intptr_t)(uintptr_t)(void *)&hook_NtFsControlFile - (intptr_t)(uintptr_t)(fn + 5);
    patch[0] = 0xE9;
    memcpy(&patch[1], &rel, 4);
    memcpy(fn, patch, sizeof patch);
#endif
    FlushInstructionCache(GetCurrentProcess(), fn, sizeof saved);

    HANDLE hf = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW NUL");

    DWORD *r_page = (DWORD *)alloc_page();
    CHECK(r_page != NULL, "alloc r_page");
    DWORD dummy_r = 0;
    const DWORD fsctl_code = 0x00090028u; /* FSCTL_IS_VOLUME_MOUNTED (FILE_DEVICE_FILE_SYSTEM=9) */

    SehCtx sctx;
    memset(&sctx, 0, sizeof sctx);
    sctx.catch_av = 1;
    TlsSetValue(g_seh_tls, &sctx);

    if (hf != INVALID_HANDLE_VALUE && r_page) {
        /* 2a. Sync success, hook makes *r read-only */
        g_fsctl_mode = 1;
        g_fsctl_r_page = r_page;
        g_fsctl_hook_hits = 0;
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            SetLastError(0);
            BOOL ok = DeviceIoControl(hf, fsctl_code, NULL, 0, NULL, 0, r_page, NULL);
            DWORD gle = GetLastError();
            InterlockedExchange(&sctx.armed, 0);
            CHECK(g_fsctl_hook_hits == 1, "2a hook hit=%ld", (long)g_fsctl_hook_hits);
            CHECK(!ok && gle == ERROR_NOACCESS, "2a sync RO *r: ok=%d gle=%lu", ok, (unsigned long)gle);
        } else {
            CHECK(0, "2a sync RO *r raised AV 0x%08lx", (unsigned long)sctx.caught);
        }
        protect_rw(r_page);

        /* 2b. Overlapped success, hook frees OVERLAPPED page */
        OVERLAPPED *ov_page = (OVERLAPPED *)alloc_page();
        CHECK(ov_page != NULL, "alloc ov_page 2b");
        if (ov_page) {
            memset(ov_page, 0, sizeof *ov_page);
            g_fsctl_mode = 2;
            g_fsctl_ov_page = ov_page;
            sctx.caught = 0;
            if (setjmp(sctx.jb) == 0) {
                InterlockedExchange(&sctx.armed, 1);
                SetLastError(0);
                BOOL ok = DeviceIoControl(hf, fsctl_code, NULL, 0, NULL, 0, &dummy_r, ov_page);
                DWORD gle = GetLastError();
                InterlockedExchange(&sctx.armed, 0);
                CHECK(!ok && gle == ERROR_NOACCESS, "2b freed ov success: ok=%d gle=%lu", ok, (unsigned long)gle);
            } else {
                CHECK(0, "2b freed ov success raised AV 0x%08lx", (unsigned long)sctx.caught);
            }
            if (g_fsctl_ov_page) { VirtualFree(g_fsctl_ov_page, 0, MEM_RELEASE); g_fsctl_ov_page = NULL; }
        }

        /* 2c. Overlapped warning (STATUS_BUFFER_OVERFLOW), hook frees OVERLAPPED page */
        ov_page = (OVERLAPPED *)alloc_page();
        CHECK(ov_page != NULL, "alloc ov_page 2c");
        if (ov_page) {
            memset(ov_page, 0, sizeof *ov_page);
            g_fsctl_mode = 3;
            g_fsctl_ov_page = ov_page;
            sctx.caught = 0;
            if (setjmp(sctx.jb) == 0) {
                InterlockedExchange(&sctx.armed, 1);
                SetLastError(0);
                BOOL ok = DeviceIoControl(hf, fsctl_code, NULL, 0, NULL, 0, &dummy_r, ov_page);
                DWORD gle = GetLastError();
                InterlockedExchange(&sctx.armed, 0);
                CHECK(!ok && gle == ERROR_NOACCESS, "2c freed ov warning: ok=%d gle=%lu", ok, (unsigned long)gle);
            } else {
                CHECK(0, "2c freed ov warning raised AV 0x%08lx", (unsigned long)sctx.caught);
            }
            if (g_fsctl_ov_page) { VirtualFree(g_fsctl_ov_page, 0, MEM_RELEASE); g_fsctl_ov_page = NULL; }
        }

        /* 2d. Overlapped STATUS_PENDING, hook makes *r page read-only */
        OVERLAPPED ov_local;
        memset(&ov_local, 0, sizeof ov_local);
        g_fsctl_mode = 4;
        g_fsctl_r_page = r_page;
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            SetLastError(0);
            BOOL ok = DeviceIoControl(hf, fsctl_code, NULL, 0, NULL, 0, r_page, &ov_local);
            DWORD gle = GetLastError();
            InterlockedExchange(&sctx.armed, 0);
            CHECK(!ok && gle == ERROR_NOACCESS, "2d pending RO *r: ok=%d gle=%lu", ok, (unsigned long)gle);
        } else {
            CHECK(0, "2d pending RO *r raised AV 0x%08lx", (unsigned long)sctx.caught);
        }
        protect_rw(r_page);

        /* 2e. Normal hooked success still writes *r == 55 */
        g_fsctl_mode = 5;
        *r_page = 0;
        BOOL ok = DeviceIoControl(hf, fsctl_code, NULL, 0, NULL, 0, r_page, NULL);
        CHECK(ok && *r_page == 55, "2e normal hooked success: ok=%d r=%lu", ok, (unsigned long)*r_page);
    }

    /* Restore NtFsControlFile immediately */
    memcpy(fn, saved, sizeof saved);
    FlushInstructionCache(GetCurrentProcess(), fn, sizeof saved);
    VirtualProtect(fn, sizeof saved, old_prot, &old_prot);
    TlsSetValue(g_seh_tls, NULL);
    if (r_page) VirtualFree(r_page, 0, MEM_RELEASE);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
}

/* ================================================================== 3-5. Chakra JSRT (SIB-H16HC-3, H16P-6, H16P-24) */

typedef uint32_t JsErrorCode;
typedef void *JsRuntimeHandle;
typedef void *JsRef;
typedef JsRef JsContextRef;
typedef JsRef JsValueRef;
typedef JsRef JsPropertyIdRef;
typedef uintptr_t JsSourceContext;

#define JS_NO_ERROR             0u
#define JS_ERR_NULL_ARGUMENT    0x10002u
#define JS_ERR_RUNTIME_IN_USE   0x10007u

typedef int (WINAPI *JsMemoryAllocationCallback)(void *state, uint32_t ev, size_t sz);
typedef JsValueRef (WINAPI *JsNativeFunction)(JsValueRef callee, unsigned char isConstruct,
                                              JsValueRef *args, uint16_t argc, void *state);
typedef unsigned char (WINAPI *JsSerializedScriptLoadSourceCallback)(JsSourceContext ctx, const WCHAR **buf);
typedef void (WINAPI *JsSerializedScriptUnloadCallback)(JsSourceContext ctx);

typedef JsErrorCode (WINAPI *pfn_JsCreateRuntime)(uint32_t, void *, JsRuntimeHandle *);
typedef JsErrorCode (WINAPI *pfn_JsDisposeRuntime)(JsRuntimeHandle);
typedef JsErrorCode (WINAPI *pfn_JsCreateContext)(JsRuntimeHandle, JsContextRef *);
typedef JsErrorCode (WINAPI *pfn_JsSetCurrentContext)(JsContextRef);
typedef JsErrorCode (WINAPI *pfn_JsSetRuntimeMemoryAllocationCallback)(JsRuntimeHandle, void *, JsMemoryAllocationCallback);
typedef JsErrorCode (WINAPI *pfn_JsGetRuntimeMemoryUsage)(JsRuntimeHandle, size_t *);
typedef JsErrorCode (WINAPI *pfn_JsCreateObject)(JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsCreateArray)(uint32_t, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsCreateArrayBuffer)(uint32_t, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsIntToNumber)(int, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsPointerToString)(const WCHAR *, size_t, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsCreateFunction)(JsNativeFunction, void *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsCallFunction)(JsValueRef, JsValueRef *, uint16_t, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsGetGlobalObject)(JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsGetPropertyIdFromName)(const WCHAR *, JsPropertyIdRef *);
typedef JsErrorCode (WINAPI *pfn_JsSetProperty)(JsValueRef, JsPropertyIdRef, JsValueRef, unsigned char);
typedef JsErrorCode (WINAPI *pfn_JsGetProperty)(JsValueRef, JsPropertyIdRef, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsDeleteProperty)(JsValueRef, JsPropertyIdRef, unsigned char, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsGetOwnPropertyDescriptor)(JsValueRef, JsPropertyIdRef, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsGetOwnPropertyNames)(JsValueRef, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsNumberToInt)(JsValueRef, int *);
typedef JsErrorCode (WINAPI *pfn_JsParseScript)(const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsRunScript)(const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsParseSerializedScriptWithCallback)(JsSerializedScriptLoadSourceCallback, JsSerializedScriptUnloadCallback, uint8_t *, JsSourceContext, const WCHAR *, JsValueRef *);
typedef JsErrorCode (WINAPI *pfn_JsRunSerializedScriptWithCallback)(JsSerializedScriptLoadSourceCallback, JsSerializedScriptUnloadCallback, uint8_t *, JsSourceContext, const WCHAR *, JsValueRef *);

static struct {
    pfn_JsCreateRuntime CreateRuntime;
    pfn_JsDisposeRuntime DisposeRuntime;
    pfn_JsCreateContext CreateContext;
    pfn_JsSetCurrentContext SetCurrentContext;
    pfn_JsSetRuntimeMemoryAllocationCallback SetMemCb;
    pfn_JsGetRuntimeMemoryUsage GetMemUsage;
    pfn_JsCreateObject CreateObject;
    pfn_JsCreateArray CreateArray;
    pfn_JsCreateArrayBuffer CreateArrayBuffer;
    pfn_JsIntToNumber IntToNumber;
    pfn_JsPointerToString PointerToString;
    pfn_JsCreateFunction CreateFunction;
    pfn_JsCallFunction CallFunction;
    pfn_JsGetGlobalObject GetGlobalObject;
    pfn_JsGetPropertyIdFromName GetPropId;
    pfn_JsSetProperty SetProperty;
    pfn_JsGetProperty GetProperty;
    pfn_JsDeleteProperty DeleteProperty;
    pfn_JsGetOwnPropertyDescriptor GetOwnPropDesc;
    pfn_JsGetOwnPropertyNames GetOwnPropNames;
    pfn_JsNumberToInt NumberToInt;
    pfn_JsParseScript ParseScript;
    pfn_JsRunScript RunScript;
    pfn_JsParseSerializedScriptWithCallback ParseSerCb;
    pfn_JsRunSerializedScriptWithCallback RunSerCb;
} g_js;

typedef struct {
    JsRuntimeHandle rt;
    JsContextRef ctx;
    int mode;
    /* mode 1: re-entrant SetCurrentContext(NULL) + DisposeRuntime */
    /* mode 2: protect out_page RO */
    /* mode 3: mutate obj props (delete target + insert 64 props) */
    /* mode 4: RaiseException(TEST_SEH_CODE) on nth JsMemoryAllocate (1-based; 0 => 1st) */
    /* mode 5: __builtin_longjmp out of JsMemoryAllocate */
    int fired;
    int target_nth;
    int seen_allocs;
    JsErrorCode dispose_rc;
    void *out_page;
    JsValueRef mut_obj;
    JsPropertyIdRef mut_del_pid;
    JsValueRef mut_val;
} JsMemState;

static void *g_blj_buf[5];

static int WINAPI js_mem_cb(void *state, uint32_t ev, size_t sz)
{
    (void)sz;
    JsMemState *ms = (JsMemState *)state;
    if (!ms || ev != 0 /* JsMemoryAllocate */) return 1;
    ms->seen_allocs++;
    if (ms->target_nth > 0 && ms->seen_allocs < ms->target_nth) return 1;
    if (ms->fired) return 1;
    ms->fired = 1;
    if (ms->mode == 1) {
        g_js.SetCurrentContext(NULL);
        ms->dispose_rc = g_js.DisposeRuntime(ms->rt);
        g_js.SetCurrentContext(ms->ctx);
    } else if (ms->mode == 2) {
        if (ms->out_page) protect_ro(ms->out_page);
    } else if (ms->mode == 3) {
        JsValueRef del_res = NULL;
        g_js.DeleteProperty(ms->mut_obj, ms->mut_del_pid, 0, &del_res);
        for (int i = 0; i < 64; i++) {
            WCHAR name[32];
            swprintf(name, 32, L"rehash_%d", i);
            JsPropertyIdRef pid = NULL;
            if (g_js.GetPropId(name, &pid) == JS_NO_ERROR && pid)
                g_js.SetProperty(ms->mut_obj, pid, ms->mut_val, 0);
        }
    } else if (ms->mode == 4) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    } else if (ms->mode == 5) {
        __builtin_longjmp(g_blj_buf, 1);
    }
    return 1;
}

typedef struct {
    JsRuntimeHandle rt;
    JsContextRef ctx;
    int mode; /* 1=dispose, 2=raise SEH, 3=__builtin_longjmp */
    int calls;
    JsErrorCode dispose_rc;
} JsNativeState;

static JsValueRef WINAPI js_native_cb(JsValueRef callee, unsigned char isConstruct,
                                      JsValueRef *args, uint16_t argc, void *state)
{
    (void)callee; (void)isConstruct; (void)args; (void)argc;
    JsNativeState *ns = (JsNativeState *)state;
    ns->calls++;
    if (ns->mode == 1) {
        g_js.SetCurrentContext(NULL);
        ns->dispose_rc = g_js.DisposeRuntime(ns->rt);
        g_js.SetCurrentContext(ns->ctx);
    } else if (ns->mode == 2) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    } else if (ns->mode == 3) {
        __builtin_longjmp(g_blj_buf, 1);
    }
    return NULL;
}

static __attribute__((noinline)) int run_blj_create_obj(JsValueRef *out)
{
    if (__builtin_setjmp(g_blj_buf) == 0) {
        g_js.CreateObject(out);
        return 0;
    }
    return 1;
}

static __attribute__((noinline)) int run_blj_call_fn(JsValueRef fn, JsValueRef *argv, JsValueRef *out)
{
    if (__builtin_setjmp(g_blj_buf) == 0) {
        g_js.CallFunction(fn, argv, 1, out);
        return 0;
    }
    return 1;
}

static JsNativeState *g_ser_state = NULL;
static const WCHAR g_ser_script[] = L"40 + 2";

static unsigned char WINAPI js_ser_load_cb(JsSourceContext sc, const WCHAR **buf)
{
    (void)sc;
    if (buf) *buf = g_ser_script;
    return 1;
}

static void WINAPI js_ser_unload_cb(JsSourceContext sc)
{
    (void)sc;
    if (!g_ser_state) return;
    g_ser_state->calls++;
    if (g_ser_state->mode == 1) {
        g_js.SetCurrentContext(NULL);
        g_ser_state->dispose_rc = g_js.DisposeRuntime(g_ser_state->rt);
        g_js.SetCurrentContext(g_ser_state->ctx);
    } else if (g_ser_state->mode == 2) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}

static void test_chakra_jsrt(void)
{
    g_wd_stage = "Chakra JSRT init";
    HMODULE mod = LoadLibraryA("chakra.dll");
    CHECK(mod != NULL, "LoadLibrary chakra.dll");
    if (!mod) return;

#define LOAD_JS(field, sym) g_js.field = (typeof(g_js.field))(void *)GetProcAddress(mod, #sym); CHECK(g_js.field != NULL, "GetProcAddress " #sym)
    LOAD_JS(CreateRuntime, JsCreateRuntime);
    LOAD_JS(DisposeRuntime, JsDisposeRuntime);
    LOAD_JS(CreateContext, JsCreateContext);
    LOAD_JS(SetCurrentContext, JsSetCurrentContext);
    LOAD_JS(SetMemCb, JsSetRuntimeMemoryAllocationCallback);
    LOAD_JS(GetMemUsage, JsGetRuntimeMemoryUsage);
    LOAD_JS(CreateObject, JsCreateObject);
    LOAD_JS(CreateArray, JsCreateArray);
    LOAD_JS(CreateArrayBuffer, JsCreateArrayBuffer);
    LOAD_JS(IntToNumber, JsIntToNumber);
    LOAD_JS(PointerToString, JsPointerToString);
    LOAD_JS(CreateFunction, JsCreateFunction);
    LOAD_JS(CallFunction, JsCallFunction);
    LOAD_JS(GetGlobalObject, JsGetGlobalObject);
    LOAD_JS(GetPropId, JsGetPropertyIdFromName);
    LOAD_JS(SetProperty, JsSetProperty);
    LOAD_JS(GetProperty, JsGetProperty);
    LOAD_JS(DeleteProperty, JsDeleteProperty);
    LOAD_JS(GetOwnPropDesc, JsGetOwnPropertyDescriptor);
    LOAD_JS(GetOwnPropNames, JsGetOwnPropertyNames);
    LOAD_JS(NumberToInt, JsNumberToInt);
    LOAD_JS(ParseScript, JsParseScript);
    LOAD_JS(RunScript, JsRunScript);
    LOAD_JS(ParseSerCb, JsParseSerializedScriptWithCallback);
    LOAD_JS(RunSerCb, JsRunSerializedScriptWithCallback);
#undef LOAD_JS
    if (!g_js.CreateRuntime || !g_js.DisposeRuntime) return;

    /* ---- 3a. SIB-H16HC-3: JsMemoryAllocationCallback re-entrant DisposeRuntime ---- */
    g_wd_stage = "SIB-H16HC-3a mem_cb dispose";
    {
        JsRuntimeHandle rt = NULL;
        JsContextRef ctx = NULL;
        CHECK(g_js.CreateRuntime(0, NULL, &rt) == JS_NO_ERROR, "3a CreateRuntime");
        CHECK(g_js.CreateContext(rt, &ctx) == JS_NO_ERROR, "3a CreateContext");
        CHECK(g_js.SetCurrentContext(ctx) == JS_NO_ERROR, "3a SetCurrentContext");

        JsMemState ms;
        memset(&ms, 0, sizeof ms);
        ms.rt = rt; ms.ctx = ctx; ms.mode = 1; ms.dispose_rc = 0xFFFFFFFFu;
        CHECK(g_js.SetMemCb(rt, &ms, js_mem_cb) == JS_NO_ERROR, "3a SetMemCb");

        JsValueRef obj = NULL;
        JsErrorCode rc = g_js.CreateObject(&obj);
        CHECK(rc == JS_NO_ERROR && obj != NULL, "3a CreateObject rc=0x%x", rc);
        CHECK(ms.fired == 1 && ms.dispose_rc == JS_ERR_RUNTIME_IN_USE,
              "3a DisposeRuntime inside JsCreateObject mem_cb: fired=%d rc=0x%x want=0x%x",
              ms.fired, ms.dispose_rc, JS_ERR_RUNTIME_IN_USE);

        ms.fired = 0; ms.dispose_rc = 0xFFFFFFFFu;
        JsValueRef ab = NULL;
        rc = g_js.CreateArrayBuffer(128, &ab);
        CHECK(rc == JS_NO_ERROR && ab != NULL, "3a CreateArrayBuffer rc=0x%x", rc);
        CHECK(ms.fired == 1 && ms.dispose_rc == JS_ERR_RUNTIME_IN_USE,
              "3a DisposeRuntime inside CreateArrayBuffer mem_cb: fired=%d rc=0x%x want=0x%x",
              ms.fired, ms.dispose_rc, JS_ERR_RUNTIME_IN_USE);

        g_js.SetMemCb(rt, NULL, NULL);
        CHECK(g_js.SetCurrentContext(NULL) == JS_NO_ERROR, "3a clear ctx");
        CHECK(g_js.DisposeRuntime(rt) == JS_NO_ERROR, "3a DisposeRuntime after unpin");
    }

    /* ---- 3b. SIB-H16HC-3: JsNativeFunction re-entrant DisposeRuntime (CallFunction + RunScript) ---- */
    g_wd_stage = "SIB-H16HC-3b native_fn dispose";
    {
        JsRuntimeHandle rt = NULL;
        JsContextRef ctx = NULL;
        CHECK(g_js.CreateRuntime(0, NULL, &rt) == JS_NO_ERROR, "3b CreateRuntime");
        CHECK(g_js.CreateContext(rt, &ctx) == JS_NO_ERROR, "3b CreateContext");
        CHECK(g_js.SetCurrentContext(ctx) == JS_NO_ERROR, "3b SetCurrentContext");

        JsNativeState ns;
        memset(&ns, 0, sizeof ns);
        ns.rt = rt; ns.ctx = ctx; ns.mode = 1; ns.dispose_rc = 0xFFFFFFFFu;

        JsValueRef fn = NULL, glob = NULL, res = NULL;
        CHECK(g_js.CreateFunction(js_native_cb, &ns, &fn) == JS_NO_ERROR, "3b CreateFunction");
        CHECK(g_js.GetGlobalObject(&glob) == JS_NO_ERROR, "3b GetGlobalObject");
        JsValueRef argv[1] = { glob };
        JsErrorCode rc = g_js.CallFunction(fn, argv, 1, &res);
        CHECK(rc == JS_NO_ERROR, "3b CallFunction rc=0x%x", rc);
        CHECK(ns.calls == 1 && ns.dispose_rc == JS_ERR_RUNTIME_IN_USE,
              "3b DisposeRuntime inside JsCallFunction: calls=%d rc=0x%x want=0x%x",
              ns.calls, ns.dispose_rc, JS_ERR_RUNTIME_IN_USE);

        JsPropertyIdRef pid_f = NULL;
        CHECK(g_js.GetPropId(L"f", &pid_f) == JS_NO_ERROR, "3b GetPropId f");
        CHECK(g_js.SetProperty(glob, pid_f, fn, 0) == JS_NO_ERROR, "3b SetProperty f");
        ns.dispose_rc = 0xFFFFFFFFu;
        rc = g_js.RunScript(L"f()", 0, L"t.js", &res);
        CHECK(rc == JS_NO_ERROR, "3b RunScript(f()) rc=0x%x", rc);
        CHECK(ns.calls == 2 && ns.dispose_rc == JS_ERR_RUNTIME_IN_USE,
              "3b DisposeRuntime inside RunScript(f()): calls=%d rc=0x%x want=0x%x",
              ns.calls, ns.dispose_rc, JS_ERR_RUNTIME_IN_USE);

        /* 3c. Serialized script unloadCb re-entrant DisposeRuntime */
        uint8_t bad_ser[16] = { 0 };
        ns.dispose_rc = 0xFFFFFFFFu; ns.calls = 0;
        g_ser_state = &ns;
        rc = g_js.RunSerCb(js_ser_load_cb, js_ser_unload_cb, bad_ser, 1, L"ser.js", &res);
        int iv = 0;
        CHECK(rc == JS_NO_ERROR && g_js.NumberToInt(res, &iv) == JS_NO_ERROR && iv == 42,
              "3c RunSerCb rc=0x%x iv=%d", rc, iv);
        CHECK(ns.calls == 1 && ns.dispose_rc == JS_ERR_RUNTIME_IN_USE,
              "3c DisposeRuntime inside unloadCb: calls=%d rc=0x%x want=0x%x",
              ns.calls, ns.dispose_rc, JS_ERR_RUNTIME_IN_USE);
        g_ser_state = NULL;

        CHECK(g_js.SetCurrentContext(NULL) == JS_NO_ERROR, "3b clear ctx");
        CHECK(g_js.DisposeRuntime(rt) == JS_NO_ERROR, "3b DisposeRuntime after unpin");
    }

    /* ---- 4a. H16P-6: Post-AppCall raw writes across JsMemoryAllocationCallback ---- */
    g_wd_stage = "H16P-6a post-AppCall out-ptr RO";
    {
        JsRuntimeHandle rt = NULL;
        JsContextRef ctx = NULL;
        CHECK(g_js.CreateRuntime(0, NULL, &rt) == JS_NO_ERROR, "4a CreateRuntime");
        CHECK(g_js.CreateContext(rt, &ctx) == JS_NO_ERROR, "4a CreateContext");
        CHECK(g_js.SetCurrentContext(ctx) == JS_NO_ERROR, "4a SetCurrentContext");

        JsValueRef obj = NULL, num = NULL;
        JsPropertyIdRef pid_k = NULL;
        CHECK(g_js.CreateObject(&obj) == JS_NO_ERROR, "4a CreateObject setup");
        CHECK(g_js.IntToNumber(77, &num) == JS_NO_ERROR, "4a IntToNumber setup");
        CHECK(g_js.GetPropId(L"k", &pid_k) == JS_NO_ERROR, "4a GetPropId k");
        CHECK(g_js.SetProperty(obj, pid_k, num, 0) == JS_NO_ERROR, "4a SetProperty k");

        JsValueRef *out_page = (JsValueRef *)alloc_page();
        CHECK(out_page != NULL, "4a alloc out_page");

        SehCtx sctx;
        memset(&sctx, 0, sizeof sctx);
        sctx.catch_av = 1;
        TlsSetValue(g_seh_tls, &sctx);

        JsMemState ms;
        memset(&ms, 0, sizeof ms);
        ms.rt = rt; ms.ctx = ctx; ms.mode = 2; ms.out_page = out_page;
        CHECK(g_js.SetMemCb(rt, &ms, js_mem_cb) == JS_NO_ERROR, "4a SetMemCb");

        if (out_page) {
#define TEST_POST_RO(label, call_expr) do { \
    protect_rw(out_page); \
    ms.fired = 0; \
    sctx.caught = 0; \
    if (setjmp(sctx.jb) == 0) { \
        InterlockedExchange(&sctx.armed, 1); \
        JsErrorCode _rc = (call_expr); \
        InterlockedExchange(&sctx.armed, 0); \
        CHECK(ms.fired == 1 && _rc == JS_ERR_NULL_ARGUMENT, \
              "4a " label ": fired=%d rc=0x%x want=0x%x", ms.fired, _rc, JS_ERR_NULL_ARGUMENT); \
    } else { \
        CHECK(0, "4a " label " raised AV 0x%08lx", (unsigned long)sctx.caught); \
    } \
} while (0)
            TEST_POST_RO("CreateObject", g_js.CreateObject(out_page));
            TEST_POST_RO("CreateArrayBuffer", g_js.CreateArrayBuffer(64, out_page));
            TEST_POST_RO("CreateArray", g_js.CreateArray(4, out_page));
            TEST_POST_RO("IntToNumber", g_js.IntToNumber(123, out_page));
            TEST_POST_RO("PointerToString", g_js.PointerToString(L"hello", 5, out_page));
            TEST_POST_RO("CreateFunction", g_js.CreateFunction(js_native_cb, NULL, out_page));
            TEST_POST_RO("ParseScript", g_js.ParseScript(L"1+2", 0, L"p.js", out_page));
            TEST_POST_RO("GetOwnPropDesc", g_js.GetOwnPropDesc(obj, pid_k, out_page));
            TEST_POST_RO("GetOwnPropNames", g_js.GetOwnPropNames(obj, out_page));
#undef TEST_POST_RO
            VirtualFree(out_page, 0, MEM_RELEASE);
        }

        /* ---- 4b. H16P-6: Iterator-invalidation UAF in GetOwnPropertyDescriptor / GetOwnPropertyNames ---- */
        g_wd_stage = "H16P-6b iterator invalidation";
        ms.mode = 3;
        ms.mut_obj = obj;
        ms.mut_del_pid = pid_k;
        ms.mut_val = num;
        ms.fired = 0;

        JsValueRef desc = NULL;
        JsErrorCode rc = g_js.GetOwnPropDesc(obj, pid_k, &desc);
        CHECK(rc == JS_NO_ERROR && desc != NULL && ms.fired == 1,
              "4b GetOwnPropDesc with rehash+delete: rc=0x%x fired=%d", rc, ms.fired);
        if (desc) {
            JsPropertyIdRef pid_val = NULL;
            JsValueRef v_out = NULL;
            int iv = 0;
            g_js.SetMemCb(rt, NULL, NULL);
            CHECK(g_js.GetPropId(L"value", &pid_val) == JS_NO_ERROR &&
                  g_js.GetProperty(desc, pid_val, &v_out) == JS_NO_ERROR &&
                  g_js.NumberToInt(v_out, &iv) == JS_NO_ERROR && iv == 77,
                  "4b snapshotted descriptor value=%d want 77", iv);
        }

        /* Now re-arm mode 3 on GetOwnPropertyNames (which allocates array + string per prop) */
        CHECK(g_js.SetProperty(obj, pid_k, num, 0) == JS_NO_ERROR, "4b restore k");
        ms.fired = 0;
        CHECK(g_js.SetMemCb(rt, &ms, js_mem_cb) == JS_NO_ERROR, "4b SetMemCb 2");
        JsValueRef names = NULL;
        rc = g_js.GetOwnPropNames(obj, &names);
        CHECK(rc == JS_NO_ERROR && names != NULL && ms.fired == 1,
              "4b GetOwnPropNames with rehash+delete: rc=0x%x fired=%d", rc, ms.fired);

        g_js.SetMemCb(rt, NULL, NULL);
        TlsSetValue(g_seh_tls, NULL);
        CHECK(g_js.SetCurrentContext(NULL) == JS_NO_ERROR, "4 clear ctx");
        CHECK(g_js.DisposeRuntime(rt) == JS_NO_ERROR, "4 DisposeRuntime");
    }

    /* ---- 5. H16P-24: SEH unwind across AppCalls releases JsRtPin & heap-guarded STL/ArrayBuffer ---- */
    g_wd_stage = "H16P-24 SEH unwind";
    {
        JsRuntimeHandle rt = NULL;
        JsContextRef ctx = NULL;
        CHECK(g_js.CreateRuntime(0, NULL, &rt) == JS_NO_ERROR, "5 CreateRuntime");
        CHECK(g_js.CreateContext(rt, &ctx) == JS_NO_ERROR, "5 CreateContext");
        CHECK(g_js.SetCurrentContext(ctx) == JS_NO_ERROR, "5 SetCurrentContext");

        SehCtx sctx;
        memset(&sctx, 0, sizeof sctx);
        sctx.catch_av = 0;
        TlsSetValue(g_seh_tls, &sctx);

        JsNativeState ns;
        memset(&ns, 0, sizeof ns);
        ns.rt = rt; ns.ctx = ctx; ns.mode = 2;

        JsValueRef fn = NULL, glob = NULL, res = NULL;
        CHECK(g_js.CreateFunction(js_native_cb, &ns, &fn) == JS_NO_ERROR, "5 CreateFunction");
        CHECK(g_js.GetGlobalObject(&glob) == JS_NO_ERROR, "5 GetGlobalObject");
        JsPropertyIdRef pid_boom = NULL;
        CHECK(g_js.GetPropId(L"boom", &pid_boom) == JS_NO_ERROR, "5 GetPropId boom");
        CHECK(g_js.SetProperty(glob, pid_boom, fn, 0) == JS_NO_ERROR, "5 SetProperty boom");

        /* 5a. SEH unwind out of JsCallFunction */
        JsValueRef argv[8];
        for (int i = 0; i < 8; i++) argv[i] = glob;
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.CallFunction(fn, argv, 8, &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5a expected SEH from JsCallFunction");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE, "5a caught=0x%08lx", (unsigned long)sctx.caught);
        }

        /* 5b. SEH unwind out of JsRunScript */
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.RunScript(L"var x = 1; boom(x, 2, 3);", 0, L"boom.js", &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5b expected SEH from JsRunScript");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE, "5b caught=0x%08lx", (unsigned long)sctx.caught);
        }

        /* 5c. SEH unwind out of JsParseSerializedScriptWithCallback & JsRunSerializedScriptWithCallback unloadCb */
        uint8_t bad_ser[16] = { 0 };
        g_ser_state = &ns;
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.ParseSerCb(js_ser_load_cb, js_ser_unload_cb, bad_ser, 1, L"ser.js", &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5c1 expected SEH from ParseSerCb");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE, "5c1 caught=0x%08lx", (unsigned long)sctx.caught);
        }

        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.RunSerCb(js_ser_load_cb, js_ser_unload_cb, bad_ser, 1, L"ser.js", &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5c2 expected SEH from RunSerCb");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE, "5c2 caught=0x%08lx", (unsigned long)sctx.caught);
        }
        g_ser_state = NULL;

        /* 5d. SEH unwind on 2nd JsMemoryAllocate (inside js_alloc_value AFTER tt_heap_alloc) rolls back buf & mem_usage */
        size_t mem_before = 0, mem_after = 0;
        CHECK(g_js.GetMemUsage(rt, &mem_before) == JS_NO_ERROR, "5d GetMemUsage before");
        JsMemState ms;
        memset(&ms, 0, sizeof ms);
        ms.rt = rt; ms.ctx = ctx; ms.mode = 4; ms.target_nth = 2;
        CHECK(g_js.SetMemCb(rt, &ms, js_mem_cb) == JS_NO_ERROR, "5d SetMemCb");
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.CreateArrayBuffer(65536, &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5d expected SEH from CreateArrayBuffer 2nd alloc");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE && ms.seen_allocs == 2,
                  "5d caught=0x%08lx seen_allocs=%d", (unsigned long)sctx.caught, ms.seen_allocs);
        }
        g_js.SetMemCb(rt, NULL, NULL);
        CHECK(g_js.GetMemUsage(rt, &mem_after) == JS_NO_ERROR && mem_after == mem_before,
              "5d mem_usage rolled back: before=%zu after=%zu", mem_before, mem_after);

        /* 5e. Deep JS recursion (20 levels -> 40+ nested unwind frames, >32 tt_unwind_locks cap) + SEH unwind out of native_fn */
        sctx.caught = 0;
        if (setjmp(sctx.jb) == 0) {
            InterlockedExchange(&sctx.armed, 1);
            g_js.RunScript(L"function r(n){ if(n<=0) return boom(); return r(n-1); } r(20);", 0, L"deep.js", &res);
            InterlockedExchange(&sctx.armed, 0);
            CHECK(0, "5e expected SEH from deep JS recursion");
        } else {
            CHECK(sctx.caught == TEST_SEH_CODE, "5e deep recursion caught=0x%08lx", (unsigned long)sctx.caught);
        }

        /* 5f. Non-RtlUnwind __builtin_longjmp out of mem_cb and native_fn still drains JsRtPin on JsDisposeRuntime */
        memset(&ms, 0, sizeof ms);
        ms.rt = rt; ms.ctx = ctx; ms.mode = 5;
        CHECK(g_js.SetMemCb(rt, &ms, js_mem_cb) == JS_NO_ERROR, "5f SetMemCb");
        CHECK(run_blj_create_obj(&res) == 1 && ms.fired == 1, "5f __builtin_longjmp out of mem_cb");
        g_js.SetMemCb(rt, NULL, NULL);

        ns.mode = 3;
        JsValueRef blj_argv[1] = { glob };
        CHECK(run_blj_call_fn(fn, blj_argv, &res) == 1, "5f __builtin_longjmp out of native_fn");

        TlsSetValue(g_seh_tls, NULL);
        CHECK(g_js.SetCurrentContext(NULL) == JS_NO_ERROR, "5 clear ctx");
        CHECK(g_js.DisposeRuntime(rt) == JS_NO_ERROR,
              "5 DisposeRuntime must succeed after SEH + deep recursion + __builtin_longjmp unwinds");
    }
}

int main(void)
{
    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, (void *)(uintptr_t)4500, 0, NULL);

    test_cowait_h16p3();
    test_fsctl_via_nt_h16p3();
    test_chakra_jsrt();

    InterlockedExchange(&g_wd_done, 1);
    if (g_wd_ev) SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    if (g_wd_ev) CloseHandle(g_wd_ev);
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_seh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_seh_tls);

    if (g_failures) {
        printf("TEST_H16_P6CJ_1440 FAIL (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H16_P6CJ_1440 OK\n");
    return 0;
}
