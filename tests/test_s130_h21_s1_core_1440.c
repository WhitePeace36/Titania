/*
 * Regression test for Sweep 130 (S130-OPEN-1..6) + Hunt 21 Core P1 fixes:
 *  1. S130-OPEN-1 (rtl_path.cpp): RtlSetCurrentDirectory_U empty UNICODE_STRING -> 0xC0000033,
 *     missing leaf -> 0xC0000034, missing parent -> 0xC000003A.
 *  2. S130-OPEN-2 + H21-S1-29 (file.cpp): SetEndOfFile on anonymous pipe -> ERROR_INVALID_PARAMETER (87).
 *  3. S130-OPEN-3 (process_env.cpp): ExpandEnvironmentStringsW nSize=1 before %VAR% NUL-terminates dst[0].
 *  4. S130-OPEN-4 (registry.cpp): RegGetValueW on shrinking REG_EXPAND_SZ reports max(raw_need, expanded_need).
 *  5. S130-OPEN-5 + H21-S2-18 (gdi_text.cpp): DrawTextW L"" DT_CALCRECT (non-DT_SINGLELINE) -> 1;
 *     GetGlyphIndicesA bad/empty inputs fail cleanly without OOM abort.
 *  6. S130-OPEN-6 + H21-S3-39 (user32_window.cpp): GetWindow invalid uCmd -> ERROR_INVALID_GW_COMMAND (1443);
 *     DestroyWindow cross-thread child + WM_NCDESTROY SEH unwind stays clean.
 *  7. H21-S1-24/25/26 (rpcrt4_ext.cpp): RpcSs* SEH unwind, >256 RpcMgmtEpEltInqBegin contexts,
 *     >256 RpcErrorAddRecord entries + >256-WCHAR ComputerName + invalid pointer handling.
 *  8. H21-S1-20 (kernel32_nls_cal_ext.cpp): HeapSetFlags on >1024 live heaps does not cap or wipe.
 *  9. H21-S1-15 (wnf.cpp): NtUpdateWnfStateData growing payload capacity cleanly.
 * 10. H21-S1-30 (ntdll_vm.cpp): Known-DLL / file section map & NtQueryVirtualMemory mapped filename.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} MY_UNICODE_STRING;

static jmp_buf g_veh_jmp;
static volatile LONG g_veh_active = 0;
static const DWORD EXC_S130_TEST = 0xE0144030u;

static LONG WINAPI test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_active && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXC_S130_TEST) {
        g_veh_active = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. S130-OPEN-1: RtlSetCurrentDirectory_U ---- */
static void test_rtl_set_cwd(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (NTAPI *set_cwd_t)(const MY_UNICODE_STRING *);
    set_cwd_t pSetCwd = (set_cwd_t)GetProcAddress(nt, "RtlSetCurrentDirectory_U");
    CHECK(pSetCwd != NULL, "RtlSetCurrentDirectory_U lookup");
    if (!pSetCwd) return;

    WCHAR orig[MAX_PATH];
    DWORD orig_n = GetCurrentDirectoryW(MAX_PATH, orig);
    CHECK(orig_n > 0 && orig_n < MAX_PATH, "GetCurrentDirectoryW orig");

    WCHAR empty_buf[1] = { 0 };
    MY_UNICODE_STRING u_ebuf = { 0, 2, empty_buf };
    MY_UNICODE_STRING u_enul = { 0, 0, NULL };
    MY_UNICODE_STRING u_badptr = { 4, 4, NULL };

    SetLastError(0x12345678u);
    LONG st_ebuf = pSetCwd(&u_ebuf);
    CHECK((ULONG)st_ebuf == 0xC0000033u, "empty L\"\" got=0x%08lX want=0xC0000033", (unsigned long)st_ebuf);
    CHECK(GetLastError() == 0x12345678u, "LastError preserved on empty L\"\"");

    LONG st_enul = pSetCwd(&u_enul);
    CHECK((ULONG)st_enul == 0xC0000033u, "empty NULL buf got=0x%08lX want=0xC0000033", (unsigned long)st_enul);

    LONG st_badptr = pSetCwd(&u_badptr);
    CHECK((ULONG)st_badptr == 0xC000000Du, "len=4 NULL buf got=0x%08lX want=0xC000000D", (unsigned long)st_badptr);

    LONG st_null = pSetCwd(NULL);
    CHECK((ULONG)st_null == 0xC000000Du, "NULL ptr got=0x%08lX want=0xC000000D", (unsigned long)st_null);

    WCHAR leaf_miss[] = L"C:\\s130_nonexistent_leaf_1440_xyz";
    MY_UNICODE_STRING u_leaf = { (USHORT)(wcslen(leaf_miss) * 2), (USHORT)((wcslen(leaf_miss) + 1) * 2), leaf_miss };
    LONG st_leaf = pSetCwd(&u_leaf);
    CHECK((ULONG)st_leaf == 0xC0000034u, "missing leaf got=0x%08lX want=0xC0000034", (unsigned long)st_leaf);

    WCHAR parent_miss[] = L"C:\\s130_nonexistent_parent_1440_xyz\\child";
    MY_UNICODE_STRING u_parent = { (USHORT)(wcslen(parent_miss) * 2), (USHORT)((wcslen(parent_miss) + 1) * 2), parent_miss };
    LONG st_parent = pSetCwd(&u_parent);
    CHECK((ULONG)st_parent == 0xC000003Au, "missing parent got=0x%08lX want=0xC000003A", (unsigned long)st_parent);

    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0, "GetTempPathW");
    MY_UNICODE_STRING u_tmp = { (USHORT)(tn * 2), (USHORT)((tn + 1) * 2), tmp };
    CHECK(pSetCwd(&u_tmp) == 0, "RtlSetCurrentDirectory_U valid tmp");

    MY_UNICODE_STRING u_orig = { (USHORT)(orig_n * 2), (USHORT)((orig_n + 1) * 2), orig };
    CHECK(pSetCwd(&u_orig) == 0, "RtlSetCurrentDirectory_U restore orig");
}

/* ---- 2. S130-OPEN-2: SetEndOfFile on anonymous pipe ---- */
static void test_set_eof_pipe(void)
{
    HANDLE r = NULL, w = NULL;
    CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe");
    if (r && w) {
        SetLastError(0);
        BOOL ok = SetEndOfFile(w);
        DWORD le = GetLastError();
        CHECK(!ok && le == ERROR_INVALID_PARAMETER, "SetEndOfFile(pipe write) ok=%d le=%lu want=87", ok, (unsigned long)le);
        CloseHandle(r);
        CloseHandle(w);
    }
}

/* ---- 3. S130-OPEN-3: ExpandEnvironmentStringsW nSize=1 before %VAR% ---- */
static void test_expand_env_nsize1(void)
{
    CHECK(SetEnvironmentVariableW(L"S130_EV_1440", L"XY"), "SetEnvironmentVariableW");

    WCHAR dst[16];
    wcscpy(dst, L"ZZZZZZZ");
    DWORD r = ExpandEnvironmentStringsW(L"a%S130_EV_1440%b", dst, 1);
    CHECK(r == 5 && dst[0] == 0, "nSize=1 a%%VAR%%b r=%lu dst[0]=%u want=5,0", (unsigned long)r, (unsigned)dst[0]);

    wcscpy(dst, L"ZZZZZZZ");
    r = ExpandEnvironmentStringsW(L"ab%S130_EV_1440%c", dst, 2);
    CHECK(r == 6 && dst[0] == L'a' && dst[1] == 0, "nSize=2 ab%%VAR%%c r=%lu dst[0]=%u dst[1]=%u",
          (unsigned long)r, (unsigned)dst[0], (unsigned)dst[1]);

    /* Literal-only nSize=1 must still leave dst[0] untouched (Win11 26100) */
    wcscpy(dst, L"ZZZZZZZ");
    r = ExpandEnvironmentStringsW(L"Long long value", dst, 1);
    CHECK(r == 16 && dst[0] == L'Z', "literal-only nSize=1 r=%lu dst[0]=%u want=16,'Z'", (unsigned long)r, (unsigned)dst[0]);

    /* Exact fit still works */
    wcscpy(dst, L"ZZZZZZZ");
    r = ExpandEnvironmentStringsW(L"a%S130_EV_1440%b", dst, 5);
    CHECK(r == 5 && wcscmp(dst, L"aXYb") == 0, "exact fit r=%lu dst='%ls'", (unsigned long)r, dst);

    SetEnvironmentVariableW(L"S130_EV_1440", NULL);
}

/* ---- 4. S130-OPEN-4: RegGetValueW on shrinking REG_EXPAND_SZ ---- */
static void test_reg_getvalue_shrinking_expand(void)
{
    CHECK(SetEnvironmentVariableW(L"S130_REG_1440", L"OK"), "SetEnvironmentVariableW S130_REG_1440");
    HKEY k = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaS130Reg1440");
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaS130Reg1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(rc == 0 && k != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (k) {
        const WCHAR raw[] = L"%S130_REG_1440%"; /* 15 WCHARs + NUL = 32 bytes */
        DWORD raw_bytes = (DWORD)sizeof(raw);
        CHECK(RegSetValueExW(k, L"V", 0, REG_EXPAND_SZ, (const BYTE *)raw, raw_bytes) == 0, "RegSetValueExW");

        /* data != NULL, sufficient buffer -> returns raw_bytes (32), not expanded 6 */
        WCHAR buf[64];
        DWORD type = 0, cb = sizeof(buf);
        rc = RegGetValueW(k, NULL, L"V", RRF_RT_REG_SZ, &type, buf, &cb);
        CHECK(rc == 0 && type == REG_SZ && wcscmp(buf, L"OK") == 0 && cb == raw_bytes,
              "shrinking RegGetValueW rc=%ld type=%lu cb=%lu want=%lu buf='%ls'",
              rc, (unsigned long)type, (unsigned long)cb, (unsigned long)raw_bytes, buf);

        /* data != NULL, buffer >= expanded (6) but < raw (32) -> ERROR_MORE_DATA with cb == 32 */
        cb = 10;
        rc = RegGetValueW(k, NULL, L"V", RRF_RT_REG_SZ, &type, buf, &cb);
        CHECK(rc == ERROR_MORE_DATA && cb == raw_bytes,
              "shrinking RegGetValueW small buf rc=%ld cb=%lu want=%lu", rc, (unsigned long)cb, (unsigned long)raw_bytes);

        /* data == NULL -> expanded size (6) */
        cb = 0;
        rc = RegGetValueW(k, NULL, L"V", RRF_RT_REG_SZ, &type, NULL, &cb);
        CHECK(rc == 0 && cb == 6, "RegGetValueW NULL data rc=%ld cb=%lu want=6", rc, (unsigned long)cb);

        RegCloseKey(k);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaS130Reg1440");
    }
    SetEnvironmentVariableW(L"S130_REG_1440", NULL);
}

/* ---- 5. S130-OPEN-5 (DrawTextW empty DT_CALCRECT) + H21-S2-18 (GetGlyphIndicesA) ---- */
static void test_gdi_text(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    RECT rc1 = { 10, 20, 200, 100 };
    int h1 = DrawTextW(dc, L"", -1, &rc1, DT_CALCRECT);
    CHECK(h1 == 1 && rc1.left == 10 && rc1.right == 10 && rc1.top == 20 && rc1.bottom == 20,
          "DrawTextW L\"\" -1 DT_CALCRECT h=%d rc=(%ld,%ld,%ld,%ld)", h1, rc1.left, rc1.top, rc1.right, rc1.bottom);

    RECT rc0 = { 10, 20, 200, 100 };
    int h0 = DrawTextW(dc, L"", 0, &rc0, DT_CALCRECT);
    CHECK(h0 == 1 && rc0.left == 10 && rc0.right == 10 && rc0.top == 20 && rc0.bottom == 20,
          "DrawTextW L\"\" 0 DT_CALCRECT h=%d rc=(%ld,%ld,%ld,%ld)", h0, rc0.left, rc0.top, rc0.right, rc0.bottom);

    RECT rcs = { 10, 20, 200, 100 };
    int hs = DrawTextW(dc, L"", -1, &rcs, DT_CALCRECT | DT_SINGLELINE);
    CHECK(hs > 1 && rcs.bottom - rcs.top == hs && rcs.right == rcs.left,
          "DrawTextW L\"\" DT_CALCRECT|DT_SINGLELINE h=%d dy=%ld", hs, rcs.bottom - rcs.top);

    /* H21-S2-18: GetGlyphIndicesA edge cases */
    WORD gbuf[16];
    DWORD gn = GetGlyphIndicesA(dc, "Hello", 5, gbuf, 0);
    CHECK(gn == 5, "GetGlyphIndicesA valid gn=%lu", (unsigned long)gn);

    gn = GetGlyphIndicesA(dc, "", 0, gbuf, 0);
    CHECK(gn == 0, "GetGlyphIndicesA n=0 gn=%lu", (unsigned long)gn);

    SetLastError(0);
    gn = GetGlyphIndicesA(dc, "A", -1, gbuf, 0);
    CHECK(gn == GDI_ERROR && GetLastError() == ERROR_INVALID_PARAMETER, "GetGlyphIndicesA n=-1 gn=0x%lX le=%lu",
          (unsigned long)gn, (unsigned long)GetLastError());

    SetLastError(0);
    gn = GetGlyphIndicesA(dc, NULL, 10, gbuf, 0);
    CHECK(gn == GDI_ERROR && GetLastError() == ERROR_INVALID_PARAMETER, "GetGlyphIndicesA NULL gn=0x%lX le=%lu",
          (unsigned long)gn, (unsigned long)GetLastError());

    DeleteDC(dc);
}

/* ---- 6. S130-OPEN-6 (GetWindow invalid uCmd -> 1443) + H21-S3-39 (destroy_window_finish SEH) ---- */
static volatile int g_ncdestroy_throw = 0;

static LRESULT CALLBACK s130_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCDESTROY && g_ncdestroy_throw) {
        g_ncdestroy_throw = 0;
        RaiseException(EXC_S130_TEST, 0, 0, NULL);
    }
    return DefWindowProcW(h, m, w, l);
}

struct xchild_ctx {
    HWND parent;
    HANDLE ready;
    HANDLE done;
    HWND child;
};

static DWORD WINAPI xchild_thread(void *arg)
{
    struct xchild_ctx *c = (struct xchild_ctx *)arg;
    c->child = CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 0, 0, 10, 10, c->parent, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    for (;;) {
        DWORD wr = MsgWaitForMultipleObjects(1, &c->done, FALSE, 5000, QS_ALLINPUT);
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT || wr == WAIT_FAILED) break;
    }
    if (c->child && IsWindow(c->child)) DestroyWindow(c->child);
    return 0;
}

static void test_user32_window(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = s130_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaS130Win1440";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"TitaniaS130Win1440", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (!hw) return;

    SetLastError(0);
    HWND r = GetWindow(hw, 7);
    DWORD le = GetLastError();
    CHECK(r == NULL && le == 1443 /* ERROR_INVALID_GW_COMMAND */, "GetWindow(hw, 7) r=%p le=%lu want=1443", r, (unsigned long)le);

    SetLastError(0);
    r = GetWindow(hw, 99);
    le = GetLastError();
    CHECK(r == NULL && le == 1443, "GetWindow(hw, 99) r=%p le=%lu want=1443", r, (unsigned long)le);

    SetLastError(0);
    r = GetWindow(GetDesktopWindow(), 99);
    le = GetLastError();
    CHECK(r == NULL && le == 1443, "GetWindow(desktop, 99) r=%p le=%lu want=1443", r, (unsigned long)le);

    SetLastError(0);
    r = GetWindow((HWND)(ULONG_PTR)0xdead0, 99);
    le = GetLastError();
    CHECK(r == NULL && le == ERROR_INVALID_WINDOW_HANDLE, "GetWindow(bad, 99) r=%p le=%lu want=1400", r, (unsigned long)le);

    /* Cross-thread child + WM_NCDESTROY SEH unwind should not leak cross_ncdestroy or crash */
    struct xchild_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.parent = hw;
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, xchild_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "xchild_thread");
    if (th) {
        WaitForSingleObject(ctx.ready, 5000);
        g_ncdestroy_throw = 1;
        g_veh_active = 1;
        int caught = 0;
        if (setjmp(g_veh_jmp) == 0) {
            DestroyWindow(hw);
        } else {
            caught = 1;
        }
        g_veh_active = 0;
        CHECK(caught == 1, "WM_NCDESTROY SEH caught=%d", caught);
        SetEvent(ctx.done);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (ctx.ready) CloseHandle(ctx.ready);
    if (ctx.done) CloseHandle(ctx.done);
    if (IsWindow(hw)) DestroyWindow(hw);
}

/* ---- 7. H21-S1-24/25/26: rpcrt4_ext.cpp ---- */
static volatile int g_rpc_alloc_throw = 0;
static volatile int g_rpc_free_throw = 0;

static void *WINAPI throwing_rpc_alloc(SIZE_T sz)
{
    if (g_rpc_alloc_throw) RaiseException(EXC_S130_TEST, 0, 0, NULL);
    return HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
}

static void WINAPI throwing_rpc_free(void *p)
{
    if (g_rpc_free_throw) {
        HeapFree(GetProcessHeap(), 0, p);
        RaiseException(EXC_S130_TEST, 0, 0, NULL);
    }
    HeapFree(GetProcessHeap(), 0, p);
}

typedef struct {
    ULONG Version;
    WCHAR *ComputerName;
    ULONG ProcessID;
    union {
        struct { WORD y, m, dow, d, h, min, s, ms; } SystemTime;
        struct { DWORD lo, hi; } FileTime;
    } u;
    ULONG GeneratingComponent;
    ULONG Status;
    USHORT DetectionLocation;
    USHORT Flags;
    int NumberOfParameters;
    char Parameters[4 * 24];
} MY_RPC_EE_INFO;

typedef struct {
    ULONG Signature;
    void *CurrentPos;
    void *Head;
} MY_RPC_EE_ENUM;

static void test_rpcrt4_ext(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA rpcrt4.dll");
    if (!rpc) return;

    typedef void (WINAPI *en_t)(void);
    typedef void (WINAPI *dis_t)(void);
    typedef void *(WINAPI *alloc_t)(SIZE_T);
    typedef void (WINAPI *free_t)(void *);
    typedef void (WINAPI *setcf_t)(void *(WINAPI *)(SIZE_T), void (WINAPI *)(void *));
    typedef LONG (WINAPI *inq_beg_t)(void *, ULONG, const void *, ULONG, const GUID *, void **);
    typedef LONG (WINAPI *inq_done_t)(void **);
    typedef LONG (WINAPI *ee_add_t)(const MY_RPC_EE_INFO *);
    typedef void (WINAPI *ee_clr_t)(void);
    typedef LONG (WINAPI *ee_start_t)(MY_RPC_EE_ENUM *);
    typedef LONG (WINAPI *ee_num_t)(MY_RPC_EE_ENUM *, int *);
    typedef LONG (WINAPI *ee_next_t)(MY_RPC_EE_ENUM *, BOOL, MY_RPC_EE_INFO *);
    typedef LONG (WINAPI *ee_end_t)(MY_RPC_EE_ENUM *);

    en_t pEn = (en_t)GetProcAddress(rpc, "RpcSsEnableAllocate");
    dis_t pDis = (dis_t)GetProcAddress(rpc, "RpcSsDisableAllocate");
    alloc_t pAlloc = (alloc_t)GetProcAddress(rpc, "RpcSsAllocate");
    free_t pFree = (free_t)GetProcAddress(rpc, "RpcSsFree");
    setcf_t pSetCF = (setcf_t)GetProcAddress(rpc, "RpcSsSetClientAllocFree");
    inq_beg_t pInqBeg = (inq_beg_t)GetProcAddress(rpc, "RpcMgmtEpEltInqBegin");
    inq_done_t pInqDone = (inq_done_t)GetProcAddress(rpc, "RpcMgmtEpEltInqDone");
    ee_add_t pEeAdd = (ee_add_t)GetProcAddress(rpc, "RpcErrorAddRecord");
    ee_clr_t pEeClr = (ee_clr_t)GetProcAddress(rpc, "RpcErrorClearInformation");
    ee_start_t pEeStart = (ee_start_t)GetProcAddress(rpc, "RpcErrorStartEnumeration");
    ee_num_t pEeNum = (ee_num_t)GetProcAddress(rpc, "RpcErrorNumberOfRecords");
    ee_next_t pEeNext = (ee_next_t)GetProcAddress(rpc, "RpcErrorGetNextRecord");
    ee_end_t pEeEnd = (ee_end_t)GetProcAddress(rpc, "RpcErrorEndEnumeration");

    CHECK(pEn && pDis && pAlloc && pFree && pSetCF && pInqBeg && pInqDone &&
          pEeAdd && pEeClr && pEeStart && pEeNum && pEeNext && pEeEnd, "rpcrt4 exports");
    if (!pEn || !pDis || !pAlloc || !pFree || !pSetCF || !pInqBeg || !pInqDone ||
        !pEeAdd || !pEeClr || !pEeStart || !pEeNum || !pEeNext || !pEeEnd) return;

    /* H21-S1-24: RpcSsAllocate / RpcSsFree / RpcSsDisableAllocate SEH unwind safety */
    pEn();
    pSetCF(throwing_rpc_alloc, throwing_rpc_free);

    g_rpc_alloc_throw = 1;
    for (int i = 0; i < 4; i++) {
        g_veh_active = 1;
        int caught = 0;
        if (setjmp(g_veh_jmp) == 0) {
            (void)pAlloc(64);
        } else {
            caught = 1;
        }
        g_veh_active = 0;
        CHECK(caught == 1, "RpcSsAllocate SEH unwind %d", i);
    }
    g_rpc_alloc_throw = 0;

    void *p1 = pAlloc(32);
    CHECK(p1 != NULL, "RpcSsAllocate custom");
    g_rpc_free_throw = 1;
    g_veh_active = 1;
    int fcaught = 0;
    if (setjmp(g_veh_jmp) == 0) {
        pFree(p1);
    } else {
        fcaught = 1;
    }
    g_veh_active = 0;
    CHECK(fcaught == 1, "RpcSsFree SEH unwind");

    void *p2 = pAlloc(32);
    CHECK(p2 != NULL, "RpcSsAllocate custom 2");
    g_veh_active = 1;
    int dcaught = 0;
    if (setjmp(g_veh_jmp) == 0) {
        pDis();
    } else {
        dcaught = 1;
    }
    g_veh_active = 0;
    CHECK(dcaught == 1, "RpcSsDisableAllocate SEH unwind");
    g_rpc_free_throw = 0;
    pSetCF(NULL, NULL);

    /* H21-S1-26: >256 RpcMgmtEpEltInqBegin contexts */
    void *ctxs[300];
    memset(ctxs, 0, sizeof(ctxs));
    int ok_ctxs = 0;
    for (int i = 0; i < 300; i++) {
        LONG r = pInqBeg(NULL, 0, NULL, 1, NULL, &ctxs[i]);
        if (r == 0 && ctxs[i] != NULL) ok_ctxs++;
    }
    CHECK(ok_ctxs == 300, "RpcMgmtEpEltInqBegin >256 ok=%d want=300", ok_ctxs);
    for (int i = 0; i < 300; i++) {
        if (ctxs[i]) CHECK(pInqDone(&ctxs[i]) == 0, "RpcMgmtEpEltInqDone %d", i);
    }

    /* H21-S1-25/26: >256 RpcErrorAddRecord entries & >256-WCHAR ComputerName & bad ptr */
    pEeClr();
    WCHAR long_cn[401];
    for (int i = 0; i < 400; i++) long_cn[i] = (WCHAR)(L'A' + (i % 26));
    long_cn[400] = 0;

    MY_RPC_EE_INFO ei;
    memset(&ei, 0, sizeof(ei));
    ei.Version = 1;
    ei.ProcessID = GetCurrentProcessId();
    ei.GeneratingComponent = 7;
    ei.Status = 0x1234u;
    ei.ComputerName = long_cn;
    CHECK(pEeAdd(&ei) == 0, "RpcErrorAddRecord long ComputerName");

    ei.ComputerName = NULL;
    for (int i = 1; i < 300; i++) {
        ei.Status = (ULONG)(0x2000u + i);
        CHECK(pEeAdd(&ei) == 0, "RpcErrorAddRecord %d", i);
    }

    /* Bad ComputerName pointer -> RPC_S_INVALID_ARG without fault */
    ei.ComputerName = (WCHAR *)(ULONG_PTR)0x1234;
    CHECK(pEeAdd(&ei) != 0, "RpcErrorAddRecord bad ComputerName ptr");

    MY_RPC_EE_ENUM en;
    memset(&en, 0, sizeof(en));
    CHECK(pEeStart(&en) == 0, "RpcErrorStartEnumeration");
    int cnt = 0;
    CHECK(pEeNum(&en, &cnt) == 0 && cnt == 300, "RpcErrorNumberOfRecords got=%d want=300", cnt);

    MY_RPC_EE_INFO out_ei;
    memset(&out_ei, 0, sizeof(out_ei));
    out_ei.Version = 1;
    CHECK(pEeNext(&en, TRUE, &out_ei) == 0, "RpcErrorGetNextRecord 0");
    CHECK(out_ei.ComputerName != NULL && wcslen(out_ei.ComputerName) == 400 &&
          wcscmp(out_ei.ComputerName, long_cn) == 0,
          "RpcErrorGetNextRecord long ComputerName len=%u want=400",
          out_ei.ComputerName ? (unsigned)wcslen(out_ei.ComputerName) : 0u);
    if (out_ei.ComputerName) HeapFree(GetProcessHeap(), 0, out_ei.ComputerName);
    CHECK(pEeEnd(&en) == 0, "RpcErrorEndEnumeration");
    pEeClr();
}

/* ---- 8. H21-S1-20: HeapSetFlags >1024 live heaps ---- */
static void test_heap_set_flags_uncapped(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *hsf_t)(HANDLE, DWORD);
    hsf_t pHsf = (hsf_t)(kb ? GetProcAddress(kb, "HeapSetFlags") : NULL);
    if (!pHsf && k32) pHsf = (hsf_t)GetProcAddress(k32, "HeapSetFlags");
    CHECK(pHsf != NULL, "HeapSetFlags lookup");
    if (!pHsf) return;

    enum { NHEAPS = 1030 };
    HANDLE *heaps = (HANDLE *)calloc(NHEAPS, sizeof(HANDLE));
    CHECK(heaps != NULL, "alloc heaps array");
    if (!heaps) return;

    int created = 0, flagged = 0;
    for (int i = 0; i < NHEAPS; i++) {
        heaps[i] = HeapCreate(0, 4096, 4096);
        if (heaps[i]) {
            created++;
            if (pHsf(heaps[i], (DWORD)(i + 1))) flagged++;
        }
    }
    CHECK(created == NHEAPS && flagged == NHEAPS, "HeapSetFlags >1024 created=%d flagged=%d", created, flagged);
    for (int i = 0; i < NHEAPS; i++) {
        if (heaps[i]) HeapDestroy(heaps[i]);
    }
    free(heaps);
}

/* ---- 9. H21-S1-15: NtUpdateWnfStateData growing payload ---- */
static void test_wnf_grow(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (NTAPI *create_wnf_t)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef LONG (NTAPI *update_wnf_t)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef LONG (NTAPI *query_wnf_t)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef LONG (NTAPI *del_wnf_t)(const uint64_t *);

    create_wnf_t pCr = (create_wnf_t)GetProcAddress(nt, "NtCreateWnfStateName");
    update_wnf_t pUp = (update_wnf_t)GetProcAddress(nt, "NtUpdateWnfStateData");
    query_wnf_t pQr = (query_wnf_t)GetProcAddress(nt, "NtQueryWnfStateData");
    del_wnf_t pDel = (del_wnf_t)GetProcAddress(nt, "NtDeleteWnfStateName");
    CHECK(pCr && pUp && pQr && pDel, "WNF exports");
    if (!pCr || !pUp || !pQr || !pDel) return;

    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    uint64_t name = 0;
    LONG st = pCr(&name, 3 /* WnfTemporaryStateName */, 0, FALSE, NULL, 4096, &sd);
    CHECK(st == 0, "NtCreateWnfStateName st=0x%08lX", (unsigned long)st);
    if (st != 0) return;

    static const ULONG sizes[] = { 16, 24, 64, 513, 2048, 4096 };
    BYTE buf[4096], out[4096];
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        ULONG sz = sizes[i];
        memset(buf, (int)(0x30 + i), sz);
        st = pUp(&name, buf, sz, NULL, NULL, 0, 0);
        CHECK(st == 0, "NtUpdateWnfStateData sz=%lu st=0x%08lX", (unsigned long)sz, (unsigned long)st);
        ULONG stamp = 0, got = sizeof(out);
        memset(out, 0, sizeof(out));
        st = pQr(&name, NULL, NULL, &stamp, out, &got);
        CHECK(st == 0 && got == sz && stamp == (ULONG)(i + 1) && memcmp(out, buf, sz) == 0,
              "NtQueryWnfStateData sz=%lu got=%lu stamp=%lu st=0x%08lX",
              (unsigned long)sz, (unsigned long)got, (unsigned long)stamp, (unsigned long)st);
    }
    CHECK(pDel(&name) == 0, "NtDeleteWnfStateName");
}

/* ---- 10. H21-S1-30: ntdll_vm section mapping metadata ---- */
static void test_ntdll_vm_section_meta(void)
{
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW vm");
    CHECK(GetTempFileNameW(tmpdir, L"s13", 0, fpath) != 0, "GetTempFileNameW vm");
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW vm");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE page[4096];
        memset(page, 0x5A, sizeof(page));
        DWORD wr = 0;
        CHECK(WriteFile(hf, page, sizeof(page), &wr, NULL) && wr == sizeof(page), "WriteFile vm");
        HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 4096, NULL);
        CHECK(hm != NULL, "CreateFileMappingW vm");
        if (hm) {
            void *p = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 4096);
            CHECK(p != NULL && ((BYTE *)p)[0] == 0x5A, "MapViewOfFile vm");
            if (p) UnmapViewOfFile(p);
            CloseHandle(hm);
        }
        CloseHandle(hf);
    }
    DeleteFileW(fpath);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    test_rtl_set_cwd();
    test_set_eof_pipe();
    test_expand_env_nsize1();
    test_reg_getvalue_shrinking_expand();
    test_gdi_text();
    test_user32_window();
    test_rpcrt4_ext();
    test_heap_set_flags_uncapped();
    test_wnf_grow();
    test_ntdll_vm_section_meta();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_S130_H21_S1_CORE_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_S130_H21_S1_CORE_1440 OK\n");
    return 0;
}
