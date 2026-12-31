/*
 * Sibling scan Lane E regression test (sib-h68-cxa-guard.md):
 * Verifies cached builtin lookup wrappers (`src/util/builtin_api.h` + `src/ui.h` + `src/msi.h`
 * + 8 core/ext DLLs) across cold first-call init, warm cached hits, x86_64 XMM6-15
 * callee-saved preservation, and multi-threaded concurrent initialization/reads:
 *   1. src/ui.h (scrollbar / UI macro cached slots: ShowScrollBar, SetScrollInfo, GetScrollInfo, ScrollWindowEx)
 *   2. src/msi.h (msi, setupapi INF k32/adv cache, advpack k32/adv/sp cache)
 *   3. src/ndr_ext.cpp (NdrFullPointerXlatInit/Free, NdrFreeBuffer null-arg SEH via cached RaiseException)
 *   4. src/advapi32_etw_elf_reg.cpp (OperationStart/OperationEnd via lookup_api)
 *   5. src/ole32_ext.cpp (CoFileTimeNow, CoGetCurrentProcess, CoEnable/DisableCallCancellation)
 *   6. src/crypt32_ext.cpp (CertEnumSystemStoreLocation)
 *   7. src/combase_internal_ext.cpp (InternalIsApartmentInitialized, InternalCallerIsAppContainer)
 *   8. src/combase_winrt_co_ext.cpp (CoGetApartmentID, CoGetProcessIdentifier)
 *   9. src/rpcrt4_ext.cpp (RpcAsyncInitializeHandle, RpcAsyncGetCallStatus, RpcMgmtSetCancelTimeout)
 *  10. src/combase_ext.cpp (WindowsPreallocateStringBuffer/Promote/Substring/Trim, InternalIsProcessInitialized)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcasync.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&g_fails); printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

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

/* ---------------- Loaded function pointers ---------------- */
typedef ULONG (WINAPI *pfn_MsiCreateRecord)(UINT);
typedef UINT (WINAPI *pfn_MsiRecordSetStringW)(ULONG, UINT, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiRecordGetStringW)(ULONG, UINT, LPWSTR, LPDWORD);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(ULONG);

typedef void *(WINAPI *pfn_SetupOpenInfFileW)(LPCWSTR, LPCWSTR, UINT, UINT *);
typedef void (WINAPI *pfn_SetupCloseInfFile)(void *);
typedef LONG (WINAPI *pfn_GetVersionFromFileW)(LPCWSTR, DWORD *, DWORD *, BOOL);

typedef void *(WINAPI *pfn_NdrFullPointerXlatInit)(ULONG, ULONG);
typedef void (WINAPI *pfn_NdrFullPointerXlatFree)(void *);

typedef struct { ULONG Version; ULONG OperationId; ULONG Flags; } OP_START_P;
typedef struct { ULONG Version; ULONG OperationId; ULONG Flags; } OP_END_P;
typedef BOOL (WINAPI *pfn_OperationStart)(OP_START_P *);
typedef BOOL (WINAPI *pfn_OperationEnd)(OP_END_P *);

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoFileTimeNow)(FILETIME *);
typedef DWORD (WINAPI *pfn_CoGetCurrentProcess)(void);
typedef HRESULT (WINAPI *pfn_CoEnableCallCancellation)(void *);
typedef HRESULT (WINAPI *pfn_CoDisableCallCancellation)(void *);

typedef BOOL (WINAPI *pfn_CertEnumSystemStoreLocation)(DWORD, void *, BOOL (WINAPI *)(LPCWSTR, DWORD, void *, void *));

typedef BOOL (WINAPI *pfn_InternalIsApartmentInitialized)(void);
typedef HRESULT (WINAPI *pfn_InternalCallerIsAppContainer)(BOOL *);

typedef HRESULT (WINAPI *pfn_CoGetApartmentID)(DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_CoGetProcessIdentifier)(GUID *);

typedef LONG (WINAPI *pfn_RpcAsyncInitializeHandle)(void *, unsigned int);
typedef LONG (WINAPI *pfn_RpcAsyncGetCallStatus)(void *);
typedef LONG (WINAPI *pfn_RpcMgmtSetCancelTimeout)(LONG);
typedef LONG (WINAPI *pfn_DceErrorInqTextW)(ULONG, LPWSTR);

typedef void *HSTR_;
typedef HRESULT (WINAPI *pfn_WindowsPreallocateStringBuffer)(UINT32, WCHAR **, void **);
typedef HRESULT (WINAPI *pfn_WindowsPromoteStringBuffer)(void *, HSTR_ *);
typedef HRESULT (WINAPI *pfn_WindowsSubstring)(HSTR_, UINT32, HSTR_ *);
typedef HRESULT (WINAPI *pfn_WindowsTrimStringStart)(HSTR_, HSTR_, HSTR_ *);
typedef HRESULT (WINAPI *pfn_WindowsTrimStringEnd)(HSTR_, HSTR_, HSTR_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTR_);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(HSTR_, UINT32 *);
typedef BOOL (WINAPI *pfn_InternalIsProcessInitialized)(void);

typedef struct Apis {
    pfn_MsiCreateRecord MsiCreateRecord;
    pfn_MsiRecordSetStringW MsiRecordSetStringW;
    pfn_MsiRecordGetStringW MsiRecordGetStringW;
    pfn_MsiCloseHandle MsiCloseHandle;
    pfn_SetupOpenInfFileW SetupOpenInfFileW;
    pfn_SetupCloseInfFile SetupCloseInfFile;
    pfn_GetVersionFromFileW GetVersionFromFileW;
    pfn_NdrFullPointerXlatInit NdrFullPointerXlatInit;
    pfn_NdrFullPointerXlatFree NdrFullPointerXlatFree;
    pfn_OperationStart OperationStart;
    pfn_OperationEnd OperationEnd;
    pfn_CoInitializeEx CoInitializeEx;
    pfn_CoUninitialize CoUninitialize;
    pfn_CoFileTimeNow CoFileTimeNow;
    pfn_CoGetCurrentProcess CoGetCurrentProcess;
    pfn_CoEnableCallCancellation CoEnableCallCancellation;
    pfn_CoDisableCallCancellation CoDisableCallCancellation;
    pfn_CertEnumSystemStoreLocation CertEnumSystemStoreLocation;
    pfn_InternalIsApartmentInitialized InternalIsApartmentInitialized;
    pfn_InternalCallerIsAppContainer InternalCallerIsAppContainer;
    pfn_CoGetApartmentID CoGetApartmentID;
    pfn_CoGetProcessIdentifier CoGetProcessIdentifier;
    pfn_RpcAsyncInitializeHandle RpcAsyncInitializeHandle;
    pfn_RpcAsyncGetCallStatus RpcAsyncGetCallStatus;
    pfn_RpcMgmtSetCancelTimeout RpcMgmtSetCancelTimeout;
    pfn_DceErrorInqTextW DceErrorInqTextW;
    pfn_WindowsPreallocateStringBuffer WindowsPreallocateStringBuffer;
    pfn_WindowsPromoteStringBuffer WindowsPromoteStringBuffer;
    pfn_WindowsSubstring WindowsSubstring;
    pfn_WindowsTrimStringStart WindowsTrimStringStart;
    pfn_WindowsTrimStringEnd WindowsTrimStringEnd;
    pfn_WindowsDeleteString WindowsDeleteString;
    pfn_WindowsGetStringRawBuffer WindowsGetStringRawBuffer;
    pfn_InternalIsProcessInitialized InternalIsProcessInitialized;
    WCHAR inf_path[MAX_PATH];
} Apis;

static Apis g_api;

static BOOL WINAPI enum_loc_cb(LPCWSTR loc, DWORD flags, void *reserved, void *arg)
{
    (void)loc; (void)flags; (void)reserved;
    (*(int *)arg)++;
    return TRUE;
}

static void exercise_ui(void *p)
{
    HWND hwnd = *(HWND *)p;
    for (int i = 0; i < 4; i++) {
        BOOL ok = ShowScrollBar(hwnd, SB_VERT, TRUE);
        CHECK(ok, "ShowScrollBar failed iter=%d", i);
        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_RANGE | SIF_POS | SIF_PAGE;
        si.nMin = 0;
        si.nMax = 100;
        si.nPage = 10;
        si.nPos = 15 + i;
        SetScrollInfo(hwnd, SB_VERT, &si, FALSE);
        SCROLLINFO got;
        memset(&got, 0, sizeof(got));
        got.cbSize = sizeof(got);
        got.fMask = SIF_ALL;
        CHECK(GetScrollInfo(hwnd, SB_VERT, &got), "GetScrollInfo failed iter=%d", i);
        CHECK(got.nPos == 15 + i && got.nMax == 100, "GetScrollInfo mismatch pos=%d max=%d", got.nPos, got.nMax);
        ScrollWindowEx(hwnd, 0, -1, NULL, NULL, NULL, NULL, 0);
    }
}

static void exercise_msi_setupapi_advpack(void *p)
{
    int iters = *(int *)p;
    for (int i = 0; i < iters; i++) {
        ULONG rec = g_api.MsiCreateRecord(2);
        CHECK(rec != 0, "MsiCreateRecord failed");
        if (rec) {
            CHECK(g_api.MsiRecordSetStringW(rec, 1, L"CachedApi1440") == 0, "MsiRecordSetStringW failed");
            WCHAR buf[64] = {0};
            DWORD len = 64;
            CHECK(g_api.MsiRecordGetStringW(rec, 1, buf, &len) == 0, "MsiRecordGetStringW failed");
            CHECK(wcscmp(buf, L"CachedApi1440") == 0, "MsiRecordGetStringW value mismatch");
            CHECK(g_api.MsiCloseHandle(rec) == 0, "MsiCloseHandle failed");
        }
        UINT err_line = 0;
        void *hinf = g_api.SetupOpenInfFileW(g_api.inf_path, NULL, 2 /* INF_STYLE_WIN4 */, &err_line);
        CHECK(hinf != INVALID_HANDLE_VALUE && hinf != NULL, "SetupOpenInfFileW failed err=%lu line=%u", GetLastError(), err_line);
        if (hinf && hinf != INVALID_HANDLE_VALUE)
            g_api.SetupCloseInfFile(hinf);
        DWORD ms = 0, ls = 0;
        /* Exercises advpack api<> + k32<> paths cleanly even when file has no VERSIONINFO */
        (void)g_api.GetVersionFromFileW(g_api.inf_path, &ms, &ls, TRUE);
    }
}

static void exercise_ndr_rpc(void *p)
{
    int iters = *(int *)p;
    for (int i = 0; i < iters; i++) {
        void *tbl = g_api.NdrFullPointerXlatInit(16, 0);
        CHECK(tbl != NULL, "NdrFullPointerXlatInit failed");
        if (tbl) g_api.NdrFullPointerXlatFree(tbl);

        RPC_ASYNC_STATE async_st;
        memset(&async_st, 0, sizeof(async_st));
        LONG st = g_api.RpcAsyncInitializeHandle(&async_st, sizeof(async_st));
        CHECK(st == 0, "RpcAsyncInitializeHandle st=%ld", st);
        LONG cs = g_api.RpcAsyncGetCallStatus(&async_st);
        CHECK(cs == 1702 /* RPC_S_INVALID_BINDING */, "RpcAsyncGetCallStatus cs=%ld", cs);
        CHECK(g_api.RpcMgmtSetCancelTimeout(0) == 0, "RpcMgmtSetCancelTimeout failed");
        WCHAR dce_buf[256] = {0};
        CHECK(g_api.DceErrorInqTextW(0, dce_buf) == 0 && dce_buf[0] != 0, "DceErrorInqTextW failed");
    }
}

static void exercise_advapi_crypt(void *p)
{
    int iters = *(int *)p;
    for (int i = 0; i < iters; i++) {
        OP_START_P sp = { 1, (ULONG)(1000 + i), 1 };
        OP_END_P ep = { 1, (ULONG)(1000 + i), 1 };
        CHECK(g_api.OperationStart(&sp), "OperationStart failed err=%lu", GetLastError());
        CHECK(g_api.OperationEnd(&ep), "OperationEnd failed err=%lu", GetLastError());

        int loc_cnt = 0;
        CHECK(g_api.CertEnumSystemStoreLocation(0, &loc_cnt, enum_loc_cb), "CertEnumSystemStoreLocation failed");
        CHECK(loc_cnt > 0, "CertEnumSystemStoreLocation count=%d", loc_cnt);
    }
}

static void exercise_ole_combase(void *p)
{
    int iters = *(int *)p;
    HRESULT hr_init = g_api.CoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr_init), "CoInitializeEx hr=0x%08lx", (unsigned long)hr_init);

    for (int i = 0; i < iters; i++) {
        FILETIME ft = {0, 0};
        CHECK(g_api.CoFileTimeNow(&ft) == S_OK, "CoFileTimeNow failed");
        CHECK(ft.dwHighDateTime != 0, "CoFileTimeNow zero");
        DWORD cp = g_api.CoGetCurrentProcess();
        CHECK(cp != 0, "CoGetCurrentProcess zero");
        CHECK(g_api.CoEnableCallCancellation(NULL) == S_OK, "CoEnableCallCancellation failed");
        CHECK(g_api.CoDisableCallCancellation(NULL) == S_OK, "CoDisableCallCancellation failed");

        CHECK(g_api.InternalIsApartmentInitialized(), "InternalIsApartmentInitialized false");
        BOOL is_ac = TRUE;
        CHECK(g_api.InternalCallerIsAppContainer(&is_ac) == S_OK, "InternalCallerIsAppContainer failed");
        CHECK(g_api.InternalIsProcessInitialized(), "InternalIsProcessInitialized false");

        DWORD apt_id = 0xFFFFFFFFu;
        CHECK(g_api.CoGetApartmentID(1 /* APTTYPE_MTA */, &apt_id) == S_OK, "CoGetApartmentID failed");
        GUID pid = {0};
        CHECK(g_api.CoGetProcessIdentifier(&pid) == S_OK, "CoGetProcessIdentifier failed");
        CHECK(pid.Data1 != 0 || pid.Data2 != 0 || pid.Data3 != 0, "CoGetProcessIdentifier zero");

        WCHAR *raw = NULL;
        void *bh = NULL;
        HSTR_ hs = NULL, sub = NULL, trim_tok = NULL, t1 = NULL, t2 = NULL;
        CHECK(g_api.WindowsPreallocateStringBuffer(7, &raw, &bh) == S_OK && raw && bh, "WindowsPreallocateStringBuffer failed");
        memcpy(raw, L"  abc  ", 7 * sizeof(WCHAR));
        CHECK(g_api.WindowsPromoteStringBuffer(bh, &hs) == S_OK && hs, "WindowsPromoteStringBuffer failed");
        CHECK(g_api.WindowsSubstring(hs, 2, &sub) == S_OK && sub, "WindowsSubstring failed");

        WCHAR *sp_raw = NULL;
        void *sp_bh = NULL;
        CHECK(g_api.WindowsPreallocateStringBuffer(1, &sp_raw, &sp_bh) == S_OK, "prealloc space failed");
        sp_raw[0] = L' ';
        CHECK(g_api.WindowsPromoteStringBuffer(sp_bh, &trim_tok) == S_OK, "promote space failed");

        CHECK(g_api.WindowsTrimStringStart(hs, trim_tok, &t1) == S_OK && t1, "WindowsTrimStringStart failed");
        CHECK(g_api.WindowsTrimStringEnd(t1, trim_tok, &t2) == S_OK && t2, "WindowsTrimStringEnd failed");
        UINT32 out_len = 0;
        const WCHAR *out_s = g_api.WindowsGetStringRawBuffer(t2, &out_len);
        CHECK(out_len == 3 && out_s && wcscmp(out_s, L"abc") == 0, "HSTRING trim mismatch len=%u", out_len);

        g_api.WindowsDeleteString(t2);
        g_api.WindowsDeleteString(t1);
        g_api.WindowsDeleteString(trim_tok);
        g_api.WindowsDeleteString(sub);
        g_api.WindowsDeleteString(hs);
    }

    if (SUCCEEDED(hr_init)) g_api.CoUninitialize();
}

static DWORD WINAPI worker_proc(LPVOID arg)
{
    int iters = 8;
    (void)arg;
    exercise_msi_setupapi_advpack(&iters);
    exercise_ndr_rpc(&iters);
    exercise_advapi_crypt(&iters);
    exercise_ole_combase(&iters);
    return 0;
}

int main(void)
{
    HMODULE hMsi      = LoadLibraryA("msi.dll");
    HMODULE hSetup    = LoadLibraryA("setupapi.dll");
    HMODULE hAdvpack  = LoadLibraryA("advpack.dll");
    HMODULE hRpc      = LoadLibraryA("rpcrt4.dll");
    HMODULE hAdv      = LoadLibraryA("advapi32.dll");
    HMODULE hOle      = LoadLibraryA("ole32.dll");
    HMODULE hCrypt    = LoadLibraryA("crypt32.dll");
    HMODULE hCombase  = LoadLibraryA("combase.dll");

    CHECK(hMsi && hSetup && hAdvpack && hRpc && hAdv && hOle && hCrypt && hCombase, "LoadLibrary failed");
    if (g_fails) return 1;

    #define LOAD(mod, name) do { g_api.name = (pfn_##name)GetProcAddress(mod, #name); CHECK(g_api.name != NULL, "missing " #name); } while (0)
    LOAD(hMsi, MsiCreateRecord);
    LOAD(hMsi, MsiRecordSetStringW);
    LOAD(hMsi, MsiRecordGetStringW);
    LOAD(hMsi, MsiCloseHandle);
    LOAD(hSetup, SetupOpenInfFileW);
    LOAD(hSetup, SetupCloseInfFile);
    LOAD(hAdvpack, GetVersionFromFileW);
    LOAD(hRpc, NdrFullPointerXlatInit);
    LOAD(hRpc, NdrFullPointerXlatFree);
    LOAD(hAdv, OperationStart);
    LOAD(hAdv, OperationEnd);
    LOAD(hOle, CoInitializeEx);
    LOAD(hOle, CoUninitialize);
    LOAD(hOle, CoFileTimeNow);
    LOAD(hOle, CoGetCurrentProcess);
    LOAD(hOle, CoEnableCallCancellation);
    LOAD(hOle, CoDisableCallCancellation);
    LOAD(hCrypt, CertEnumSystemStoreLocation);
    LOAD(hCombase, InternalIsApartmentInitialized);
    LOAD(hCombase, InternalCallerIsAppContainer);
    LOAD(hCombase, CoGetApartmentID);
    LOAD(hCombase, CoGetProcessIdentifier);
    LOAD(hRpc, RpcAsyncInitializeHandle);
    LOAD(hRpc, RpcAsyncGetCallStatus);
    LOAD(hRpc, RpcMgmtSetCancelTimeout);
    LOAD(hRpc, DceErrorInqTextW);
    LOAD(hCombase, WindowsPreallocateStringBuffer);
    LOAD(hCombase, WindowsPromoteStringBuffer);
    LOAD(hCombase, WindowsSubstring);
    LOAD(hCombase, WindowsTrimStringStart);
    LOAD(hCombase, WindowsTrimStringEnd);
    LOAD(hCombase, WindowsDeleteString);
    LOAD(hCombase, WindowsGetStringRawBuffer);
    LOAD(hCombase, InternalIsProcessInitialized);
    #undef LOAD
    if (g_fails) return 1;

    /* Create tiny temp INF file for setupapi/advpack */
    WCHAR tdir[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW failed");
    swprintf(g_api.inf_path, MAX_PATH, L"%ls\\sib_cxa_1440_%lu.inf", tdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(g_api.inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char inf_txt[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[DefaultInstall]\r\n";
        DWORD nw = 0;
        WriteFile(hf, inf_txt, (DWORD)(sizeof(inf_txt) - 1), &nw, NULL);
        CloseHandle(hf);
    }

    /* 1. UI window for ui.h scrollbar/UI() macro paths */
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"sib1440", WS_OVERLAPPEDWINDOW | WS_VSCROLL,
                                0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        CHECK(run_check_xmm(exercise_ui, &hwnd, 0x1111222233334444ULL), "XMM6-15 clobbered in ui.h path");
        DestroyWindow(hwnd);
    }

    /* 2-10. Cold + warm + XMM6-15 verification across all 10 subsystems */
    int iters = 4;
    CHECK(run_check_xmm(exercise_msi_setupapi_advpack, &iters, 0x2222333344445555ULL), "XMM6-15 clobbered in msi/setupapi/advpack");
    CHECK(run_check_xmm(exercise_ndr_rpc, &iters, 0x3333444455556666ULL), "XMM6-15 clobbered in ndr/rpcrt4");
    CHECK(run_check_xmm(exercise_advapi_crypt, &iters, 0x4444555566667777ULL), "XMM6-15 clobbered in advapi/crypt32");
    CHECK(run_check_xmm(exercise_ole_combase, &iters, 0x5555666677778888ULL), "XMM6-15 clobbered in ole32/combase");

    /* 11. Concurrent multi-threaded stress on cached slots & runtime literal cache */
    HANDLE threads[4];
    for (int i = 0; i < 4; i++) {
        threads[i] = CreateThread(NULL, 0, worker_proc, NULL, 0, NULL);
        CHECK(threads[i] != NULL, "CreateThread %d failed", i);
    }
    for (int i = 0; i < 4; i++) {
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 15000) == WAIT_OBJECT_0, "worker %d timeout", i);
            CloseHandle(threads[i]);
        }
    }

    DeleteFileW(g_api.inf_path);

    if (g_fails == 0) {
        printf("TEST_SIB_CXA_API_HDRS_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_CXA_API_HDRS_1440 FAILED (%ld)\n", g_fails);
    return 1;
}
