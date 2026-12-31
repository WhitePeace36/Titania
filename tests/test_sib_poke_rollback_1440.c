/*
 * Dual-arch regression test for Systemic Post-Publish !tt_poke Rollback
 * Double-Free / UAF / Handle-Slot ABA Fixes (Wave 1, scans/sib-poke-rollback-uaf.md):
 *   - P0: BackupRead, BackupWrite, CreateUmsCompletionList, CreateUmsThreadContext
 *   - P1: CreatePseudoConsole, TdhCreatePayloadFilter, TdhOpenDecodingHandle,
 *         DnsAcquireContextHandle_W, ScriptStringAnalyse, UspAllocTemp,
 *         PssWalkMarkerCreate, RpcErrorStartEnumeration (H58-DLK-05),
 *         FreePrinterNotifyInfo, Schannel/NTLM QueryContextAttributes/ExportSecurityContext
 *   - P2: RtwqJoinWorkQueue, WIC CreateNewFrame, RegisterIdleTask,
 *         RegLoadAppKeyW, OpenFile / LZOpenFileA, RtlpNtCreateKey,
 *         QuerySecurityContextToken, RegisterScaleChangeEvent, SHCreateThreadWithHandle
 *
 * Exercises both static unwritable (*out in PAGE_READONLY) and concurrent
 * VirtualProtect page-flipping rollback stress (RW <-> RO) + concurrent
 * close/abort/free where practical so post-publish !tt_poke rollbacks execute
 * repeatedly without UAF, double-free, lock underflow, or handle-slot ABA.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* Shared RW<->RO page flipper to hit the post-probe, post-publish !tt_poke window. */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flipper_thread(void *arg)
{
    FlipCtx *f = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&f->stop, 0, 0)) {
        VirtualProtect(f->page, 4096, PAGE_READONLY, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
        VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *f, void *page)
{
    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    memset(page, 0, 4096);
    f->page = page;
    f->stop = 0;
    f->flips = 0;
    return CreateThread(NULL, 0, flipper_thread, f, 0, NULL);
}

static void stop_flipper(FlipCtx *f, HANDLE th)
{
    DWORD oldp = 0;
    InterlockedExchange(&f->stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
}

/* =========================================================================
 * 1. P0: BackupRead / BackupWrite rollback + concurrent abort
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_BackupRead)(HANDLE, LPBYTE, DWORD, LPDWORD, BOOL, BOOL, LPVOID *);
typedef BOOL (WINAPI *pfn_BackupWrite)(HANDLE, LPBYTE, DWORD, LPDWORD, BOOL, BOOL, LPVOID *);

typedef struct {
    pfn_BackupRead fn_read;
    HANDLE file;
    void **ctx_slot;
    volatile LONG stop;
} BackupAbortCtx;

static DWORD WINAPI backup_abort_thread(void *arg)
{
    BackupAbortCtx *b = (BackupAbortCtx *)arg;
    BYTE tmp[16];
    DWORD got = 0;
    while (!InterlockedCompareExchange(&b->stop, 0, 0)) {
        b->fn_read(b->file, tmp, 0, &got, TRUE, FALSE, b->ctx_slot);
        SwitchToThread();
    }
    return 0;
}

static void test_backup_rw(void *ro_page, void *flip_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_BackupRead fn_read = (pfn_BackupRead)GetProcAddress(k32, "BackupRead");
    pfn_BackupWrite fn_write = (pfn_BackupWrite)GetProcAddress(k32, "BackupWrite");
    CHECK(fn_read && fn_write, "BackupRead/BackupWrite exports present");
    if (!fn_read || !fn_write) return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "bkr", 0, path);
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "backup temp file");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, "backup-payload-1440", 19, &wr, NULL);
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);

    BYTE buf[64];
    DWORD n = 0;
    CHECK(!fn_read(hf, buf, sizeof(buf), &n, FALSE, FALSE, (void **)ro_page), "BackupRead RO ctx_ptr fails");
    CHECK(!fn_write(hf, buf, 16, &n, FALSE, FALSE, (void **)ro_page), "BackupWrite RO ctx_ptr fails");

    /* Normal lifecycle */
    void *ctx = NULL;
    CHECK(fn_read(hf, buf, sizeof(buf), &n, FALSE, FALSE, &ctx) && ctx != NULL, "BackupRead normal");
    CHECK(fn_read(hf, buf, 0, &n, TRUE, FALSE, &ctx) && ctx == NULL, "BackupRead abort");

    /* Concurrent page-flip + concurrent abort stress */
    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, flip_page);
    BackupAbortCtx ac = { fn_read, hf, (void **)flip_page, 0 };
    HANDLE ath = CreateThread(NULL, 0, backup_abort_thread, &ac, 0, NULL);
    for (int i = 0; i < 300; i++) {
        DWORD got = 0;
        if (fn_read(hf, buf, sizeof(buf), &got, FALSE, FALSE, (void **)flip_page)) {
            fn_read(hf, buf, 0, &got, TRUE, FALSE, (void **)flip_page);
        }
    }
    InterlockedExchange(&ac.stop, 1);
    if (ath) { WaitForSingleObject(ath, 5000); CloseHandle(ath); }
    stop_flipper(&fc, fth);
    /* Cleanup any surviving ctx */
    DWORD got = 0;
    if (*(void **)flip_page) fn_read(hf, buf, 0, &got, TRUE, FALSE, (void **)flip_page);

    /* BackupWrite flip stress */
    fth = start_flipper(&fc, flip_page);
    for (int i = 0; i < 200; i++) {
        DWORD wgot = 0;
        if (fn_write(hf, buf, 0, &wgot, FALSE, FALSE, (void **)flip_page)) {
            fn_write(hf, buf, 0, &wgot, TRUE, FALSE, (void **)flip_page);
        }
    }
    stop_flipper(&fc, fth);
    if (*(void **)flip_page) fn_write(hf, buf, 0, &got, TRUE, FALSE, (void **)flip_page);

    CloseHandle(hf);
    DeleteFileA(path);
}

/* =========================================================================
 * 2. P0: UMS CompletionList & ThreadContext rollback stress
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_CreateUmsCompletionList)(void **);
typedef BOOL (WINAPI *pfn_DeleteUmsCompletionList)(void *);
typedef BOOL (WINAPI *pfn_GetUmsCompletionListEvent)(void *, HANDLE *);
typedef BOOL (WINAPI *pfn_CreateUmsThreadContext)(void **);
typedef BOOL (WINAPI *pfn_DeleteUmsThreadContext)(void *);

static void test_ums(void *ro_page, void *flip_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateUmsCompletionList fn_cl = (pfn_CreateUmsCompletionList)GetProcAddress(k32, "CreateUmsCompletionList");
    pfn_DeleteUmsCompletionList fn_dl = (pfn_DeleteUmsCompletionList)GetProcAddress(k32, "DeleteUmsCompletionList");
    pfn_GetUmsCompletionListEvent fn_ev = (pfn_GetUmsCompletionListEvent)GetProcAddress(k32, "GetUmsCompletionListEvent");
    pfn_CreateUmsThreadContext fn_cc = (pfn_CreateUmsThreadContext)GetProcAddress(k32, "CreateUmsThreadContext");
    pfn_DeleteUmsThreadContext fn_dc = (pfn_DeleteUmsThreadContext)GetProcAddress(k32, "DeleteUmsThreadContext");
#ifdef _WIN64
    CHECK(fn_cl && fn_dl && fn_ev && fn_cc && fn_dc, "UMS exports present");
#endif
    if (!fn_cl || !fn_dl || !fn_ev || !fn_cc || !fn_dc) return;

    CHECK(!fn_cl((void **)ro_page), "CreateUmsCompletionList RO fails");
    CHECK(!fn_cc((void **)ro_page), "CreateUmsThreadContext RO fails");

    void *lst = NULL, *ctx = NULL;
    HANDLE ev = NULL;
    CHECK(fn_cl(&lst) && lst != NULL, "CreateUmsCompletionList normal");
    CHECK(fn_ev(lst, &ev) && ev != NULL, "GetUmsCompletionListEvent normal");
    CHECK(fn_dl(lst), "DeleteUmsCompletionList normal");
    CHECK(fn_cc(&ctx) && ctx != NULL, "CreateUmsThreadContext normal");
    CHECK(fn_dc(ctx), "DeleteUmsThreadContext normal");

    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, flip_page);
    for (int i = 0; i < 200; i++) {
        if (fn_cl((void **)flip_page)) {
            void *p = *(void **)flip_page;
            if (p) fn_dl(p);
        }
        if (fn_cc((void **)flip_page)) {
            void *p = *(void **)flip_page;
            if (p) fn_dc(p);
        }
    }
    stop_flipper(&fc, fth);
}

/* =========================================================================
 * 3. P1: CreatePseudoConsole rollback stress
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_CreatePseudoConsole)(DWORD, HANDLE, HANDLE, DWORD, void **);
typedef void (WINAPI *pfn_ClosePseudoConsole)(void *);

static void test_pseudoconsole(void *ro_page, void *flip_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_CreatePseudoConsole fn_cpc = (pfn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole");
    pfn_ClosePseudoConsole fn_close = (pfn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(fn_cpc && fn_close, "CreatePseudoConsole/ClosePseudoConsole present");
    if (!fn_cpc || !fn_close) return;

    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    CHECK(CreatePipe(&in_r, &in_w, NULL, 0) && CreatePipe(&out_r, &out_w, NULL, 0), "hpcon pipes");
    DWORD sz = (25u << 16) | 80u;
    CHECK(FAILED(fn_cpc(sz, in_r, out_w, 0, (void **)ro_page)), "CreatePseudoConsole RO fails");

    void *hp = NULL;
    CHECK(SUCCEEDED(fn_cpc(sz, in_r, out_w, 0, &hp)) && hp != NULL, "CreatePseudoConsole normal");
    if (hp) fn_close(hp);

    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, flip_page);
    for (int i = 0; i < 120; i++) {
        if (SUCCEEDED(fn_cpc(sz, in_r, out_w, 0, (void **)flip_page))) {
            void *p = *(void **)flip_page;
            if (p) fn_close(p);
        }
    }
    stop_flipper(&fc, fth);
    CloseHandle(in_r); CloseHandle(in_w);
    CloseHandle(out_r); CloseHandle(out_w);
}

/* =========================================================================
 * 4. P1: TDH (TdhCreatePayloadFilter, TdhOpenDecodingHandle)
 * ========================================================================= */
typedef struct {
    USHORT Id; UCHAR Version; UCHAR Channel; UCHAR Level; UCHAR Opcode; USHORT Task; ULONGLONG Keyword;
} TDH_EV_DESC;
typedef struct {
    LPWSTR FieldName; USHORT CompareOp; LPWSTR Value;
} TDH_PRED;
typedef ULONG (WINAPI *pfn_TdhCreatePayloadFilter)(const GUID *, const TDH_EV_DESC *, BOOLEAN, ULONG, const TDH_PRED *, void **);
typedef ULONG (WINAPI *pfn_TdhDeletePayloadFilter)(void **);
typedef ULONG (WINAPI *pfn_TdhOpenDecodingHandle)(HANDLE *);
typedef ULONG (WINAPI *pfn_TdhCloseDecodingHandle)(HANDLE);

static void test_tdh(void *ro_page, void *flip_page)
{
    HMODULE m = LoadLibraryA("tdh.dll");
    CHECK(m != NULL, "load tdh.dll");
    if (!m) return;
    pfn_TdhCreatePayloadFilter fn_cf = (pfn_TdhCreatePayloadFilter)GetProcAddress(m, "TdhCreatePayloadFilter");
    pfn_TdhDeletePayloadFilter fn_df = (pfn_TdhDeletePayloadFilter)GetProcAddress(m, "TdhDeletePayloadFilter");
    pfn_TdhOpenDecodingHandle fn_oh = (pfn_TdhOpenDecodingHandle)GetProcAddress(m, "TdhOpenDecodingHandle");
    pfn_TdhCloseDecodingHandle fn_ch = (pfn_TdhCloseDecodingHandle)GetProcAddress(m, "TdhCloseDecodingHandle");
    CHECK(fn_cf && fn_df && fn_oh && fn_ch, "tdh exports");
    if (!fn_cf || !fn_df || !fn_oh || !fn_ch) return;

    GUID prov = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    TDH_EV_DESC desc = { 1, 0, 0, 4, 0, 0, 0 };
    TDH_PRED pred = { L"FieldA", 0, L"ValA" };

    CHECK(fn_cf(&prov, &desc, FALSE, 1, &pred, (void **)ro_page) != ERROR_SUCCESS, "TdhCreatePayloadFilter RO fails");
    CHECK(fn_oh((HANDLE *)ro_page) != ERROR_SUCCESS, "TdhOpenDecodingHandle RO fails");

    void *pf = NULL;
    HANDLE dh = NULL;
    CHECK(fn_cf(&prov, &desc, FALSE, 1, &pred, &pf) == ERROR_SUCCESS && pf != NULL, "TdhCreatePayloadFilter normal");
    CHECK(fn_df(&pf) == ERROR_SUCCESS && pf == NULL, "TdhDeletePayloadFilter normal");
    CHECK(fn_oh(&dh) == ERROR_SUCCESS && dh != NULL, "TdhOpenDecodingHandle normal");
    CHECK(fn_ch(dh) == ERROR_SUCCESS, "TdhCloseDecodingHandle normal");

    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, flip_page);
    for (int i = 0; i < 200; i++) {
        if (fn_cf(&prov, &desc, FALSE, 1, &pred, (void **)flip_page) == ERROR_SUCCESS) {
            void *p = *(void **)flip_page;
            if (p) fn_df(&p);
        }
        if (fn_oh((HANDLE *)flip_page) == ERROR_SUCCESS) {
            HANDLE h = *(HANDLE *)flip_page;
            if (h) fn_ch(h);
        }
    }
    stop_flipper(&fc, fth);
}

/* =========================================================================
 * 5. P1: DnsAcquireContextHandle_W, ScriptStringAnalyse/UspAllocTemp, PssWalkMarkerCreate
 * ========================================================================= */
typedef LONG (WINAPI *pfn_DnsAcquireContextHandle_W)(DWORD, void *, HANDLE *);
typedef void (WINAPI *pfn_DnsReleaseContextHandle)(HANDLE);
typedef HRESULT (WINAPI *pfn_ScriptStringAnalyse)(HDC, const void *, int, int, int, DWORD, int, void *, void *, const int *, void *, const BYTE *, void **);
typedef HRESULT (WINAPI *pfn_ScriptStringFree)(void **);
typedef HRESULT (WINAPI *pfn_UspAllocTemp)(int, void **);
typedef HRESULT (WINAPI *pfn_UspFreeMem)(void *);
typedef DWORD (WINAPI *pfn_PssWalkMarkerCreate)(const void *, void **);
typedef DWORD (WINAPI *pfn_PssWalkMarkerFree)(void *);
typedef BOOL (WINAPI *pfn_FreePrinterNotifyInfo)(void *);

static void test_dns_usp_pss_spool(void *ro_page, void *flip_page)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    if (dns) {
        pfn_DnsAcquireContextHandle_W fn_a = (pfn_DnsAcquireContextHandle_W)GetProcAddress(dns, "DnsAcquireContextHandle_W");
        pfn_DnsReleaseContextHandle fn_r = (pfn_DnsReleaseContextHandle)GetProcAddress(dns, "DnsReleaseContextHandle");
        CHECK(fn_a && fn_r, "dnsapi exports");
        if (fn_a && fn_r) {
            CHECK(fn_a(0, NULL, (HANDLE *)ro_page) != 0, "DnsAcquireContextHandle_W RO fails");
            HANDLE h = NULL;
            CHECK(fn_a(0, NULL, &h) == 0 && h != NULL, "DnsAcquireContextHandle_W normal");
            if (h) fn_r(h);
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 150; i++) {
                if (fn_a(0, NULL, (HANDLE *)flip_page) == 0) {
                    HANDLE cur = *(HANDLE *)flip_page;
                    if (cur) fn_r(cur);
                }
            }
            stop_flipper(&fc, fth);
        }
    }

    HMODULE usp = LoadLibraryA("usp10.dll");
    if (usp) {
        pfn_ScriptStringAnalyse fn_sa = (pfn_ScriptStringAnalyse)GetProcAddress(usp, "ScriptStringAnalyse");
        pfn_ScriptStringFree fn_sf = (pfn_ScriptStringFree)GetProcAddress(usp, "ScriptStringFree");
        pfn_UspAllocTemp fn_ua = (pfn_UspAllocTemp)GetProcAddress(usp, "UspAllocTemp");
        pfn_UspFreeMem fn_uf = (pfn_UspFreeMem)GetProcAddress(usp, "UspFreeMem");
        CHECK(fn_sa && fn_sf && fn_ua && fn_uf, "usp10 exports");
        if (fn_sa && fn_sf && fn_ua && fn_uf) {
            const WCHAR *txt = L"Hello";
            CHECK(FAILED(fn_sa(NULL, txt, 5, 0, -1, 0, 0, NULL, NULL, NULL, NULL, NULL, (void **)ro_page)), "ScriptStringAnalyse RO fails");
            CHECK(FAILED(fn_ua(64, (void **)ro_page)), "UspAllocTemp RO fails");
            void *ssa = NULL, *mem = NULL;
            CHECK(SUCCEEDED(fn_sa(NULL, txt, 5, 0, -1, 0, 0, NULL, NULL, NULL, NULL, NULL, &ssa)) && ssa != NULL, "ScriptStringAnalyse normal");
            if (ssa) CHECK(SUCCEEDED(fn_sf(&ssa)), "ScriptStringFree normal");
            CHECK(SUCCEEDED(fn_ua(64, &mem)) && mem != NULL, "UspAllocTemp normal");
            if (mem) CHECK(SUCCEEDED(fn_uf(mem)), "UspFreeMem normal");
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 150; i++) {
                if (SUCCEEDED(fn_sa(NULL, txt, 5, 0, -1, 0, 0, NULL, NULL, NULL, NULL, NULL, (void **)flip_page))) {
                    void *p = *(void **)flip_page;
                    if (p) fn_sf(&p);
                }
                if (SUCCEEDED(fn_ua(32, (void **)flip_page))) {
                    void *p = *(void **)flip_page;
                    if (p) fn_uf(p);
                }
            }
            stop_flipper(&fc, fth);
        }
    }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_PssWalkMarkerCreate fn_pc = (pfn_PssWalkMarkerCreate)GetProcAddress(k32, "PssWalkMarkerCreate");
    pfn_PssWalkMarkerFree fn_pf = (pfn_PssWalkMarkerFree)GetProcAddress(k32, "PssWalkMarkerFree");
    CHECK(fn_pc && fn_pf, "PssWalkMarker exports");
    if (fn_pc && fn_pf) {
        CHECK(fn_pc(NULL, (void **)ro_page) != ERROR_SUCCESS, "PssWalkMarkerCreate RO fails");
        void *mk = NULL;
        CHECK(fn_pc(NULL, &mk) == ERROR_SUCCESS && mk != NULL, "PssWalkMarkerCreate normal");
        if (mk) CHECK(fn_pf(mk) == ERROR_SUCCESS, "PssWalkMarkerFree normal");
        FlipCtx fc;
        HANDLE fth = start_flipper(&fc, flip_page);
        for (int i = 0; i < 150; i++) {
            if (fn_pc(NULL, (void **)flip_page) == ERROR_SUCCESS) {
                void *p = *(void **)flip_page;
                if (p) fn_pf(p);
            }
        }
        stop_flipper(&fc, fth);
    }

    HMODULE sp = LoadLibraryA("winspool.drv");
    if (sp) {
        pfn_FreePrinterNotifyInfo fn_fpni = (pfn_FreePrinterNotifyInfo)GetProcAddress(sp, "FreePrinterNotifyInfo");
        CHECK(fn_fpni != NULL, "FreePrinterNotifyInfo export");
        if (fn_fpni) {
            /* Untracked pointer must NOT crash or double-free */
            int dummy = 0;
            CHECK(fn_fpni(&dummy) == TRUE, "FreePrinterNotifyInfo untracked safe");
        }
    }
}

/* =========================================================================
 * 6. H58-DLK-05: RpcErrorStartEnumeration rollback stress
 * ========================================================================= */
typedef struct {
    ULONG Signature; void *CurrentPos; void *Head;
} RPC_EE_HANDLE;
typedef struct {
    ULONG Version; LPWSTR ComputerName; ULONG ProcessID;
    union { SYSTEMTIME SystemTime; FILETIME FileTime; } u;
    ULONG GeneratingComponent; ULONG Status; USHORT DetectionLocation; USHORT Flags;
    int NumberOfParameters;
    BYTE Params[96];
} RPC_EE_INFO;
typedef LONG (WINAPI *pfn_RpcErrorAddRecord)(const RPC_EE_INFO *);
typedef LONG (WINAPI *pfn_RpcErrorStartEnumeration)(RPC_EE_HANDLE *);
typedef LONG (WINAPI *pfn_RpcErrorEndEnumeration)(RPC_EE_HANDLE *);

static void test_rpc_ee(void *ro_page, void *flip_page)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "load rpcrt4.dll");
    if (!rpc) return;
    pfn_RpcErrorAddRecord fn_add = (pfn_RpcErrorAddRecord)GetProcAddress(rpc, "RpcErrorAddRecord");
    pfn_RpcErrorStartEnumeration fn_st = (pfn_RpcErrorStartEnumeration)GetProcAddress(rpc, "RpcErrorStartEnumeration");
    pfn_RpcErrorEndEnumeration fn_en = (pfn_RpcErrorEndEnumeration)GetProcAddress(rpc, "RpcErrorEndEnumeration");
    CHECK(fn_add && fn_st && fn_en, "RpcError exports");
    if (!fn_add || !fn_st || !fn_en) return;

    RPC_EE_INFO info;
    memset(&info, 0, sizeof(info));
    info.Version = 1;
    info.ProcessID = GetCurrentProcessId();
    info.GeneratingComponent = 1;
    info.Status = 5;
    CHECK(fn_add(&info) == 0, "RpcErrorAddRecord");
    CHECK(fn_st((RPC_EE_HANDLE *)ro_page) != 0, "RpcErrorStartEnumeration RO fails");

    RPC_EE_HANDLE eh;
    memset(&eh, 0, sizeof(eh));
    CHECK(fn_st(&eh) == 0 && eh.Head != NULL, "RpcErrorStartEnumeration normal");
    CHECK(fn_en(&eh) == 0, "RpcErrorEndEnumeration normal");

    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, flip_page);
    for (int i = 0; i < 150; i++) {
        if (fn_st((RPC_EE_HANDLE *)flip_page) == 0) {
            RPC_EE_HANDLE copy = *(RPC_EE_HANDLE *)flip_page;
            fn_en(&copy);
        }
    }
    stop_flipper(&fc, fth);
}

/* =========================================================================
 * 7. P1/P2: Schannel/NTLM QueryContextAttributes + QuerySecurityContextToken + ExportSecurityContext
 * ========================================================================= */
typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } SEC_HANDLE_;
typedef struct { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; } SEC_BUF_;
typedef struct { ULONG ulVersion; ULONG cBuffers; SEC_BUF_ *pBuffers; } SEC_BUF_DESC_;
typedef LONG (WINAPI *pfn_AcquireCredentialsHandleA)(char *, char *, ULONG, void *, void *, void *, void *, SEC_HANDLE_ *, LARGE_INTEGER *);
typedef LONG (WINAPI *pfn_InitializeSecurityContextA)(SEC_HANDLE_ *, SEC_HANDLE_ *, char *, ULONG, ULONG, ULONG, SEC_BUF_DESC_ *, ULONG, SEC_HANDLE_ *, SEC_BUF_DESC_ *, ULONG *, LARGE_INTEGER *);
typedef LONG (WINAPI *pfn_AcceptSecurityContext)(SEC_HANDLE_ *, SEC_HANDLE_ *, SEC_BUF_DESC_ *, ULONG, ULONG, SEC_HANDLE_ *, SEC_BUF_DESC_ *, ULONG *, LARGE_INTEGER *);
typedef LONG (WINAPI *pfn_QueryContextAttributesA)(SEC_HANDLE_ *, ULONG, void *);
typedef LONG (WINAPI *pfn_QuerySecurityContextToken)(SEC_HANDLE_ *, HANDLE *);
typedef LONG (WINAPI *pfn_ExportSecurityContext)(SEC_HANDLE_ *, ULONG, SEC_BUF_ *, HANDLE *);
typedef LONG (WINAPI *pfn_FreeContextBuffer)(void *);
typedef LONG (WINAPI *pfn_DeleteSecurityContext)(SEC_HANDLE_ *);
typedef LONG (WINAPI *pfn_FreeCredentialsHandle)(SEC_HANDLE_ *);

static void test_schannel_ntlm(void *ro_page, void *flip_page)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "load secur32.dll");
    if (!sec) return;
    pfn_AcquireCredentialsHandleA fn_acq = (pfn_AcquireCredentialsHandleA)GetProcAddress(sec, "AcquireCredentialsHandleA");
    pfn_InitializeSecurityContextA fn_isc = (pfn_InitializeSecurityContextA)GetProcAddress(sec, "InitializeSecurityContextA");
    pfn_AcceptSecurityContext fn_asc = (pfn_AcceptSecurityContext)GetProcAddress(sec, "AcceptSecurityContext");
    pfn_QueryContextAttributesA fn_qca = (pfn_QueryContextAttributesA)GetProcAddress(sec, "QueryContextAttributesA");
    pfn_QuerySecurityContextToken fn_qtok = (pfn_QuerySecurityContextToken)GetProcAddress(sec, "QuerySecurityContextToken");
    pfn_ExportSecurityContext fn_exp = (pfn_ExportSecurityContext)GetProcAddress(sec, "ExportSecurityContext");
    pfn_FreeContextBuffer fn_fcb = (pfn_FreeContextBuffer)GetProcAddress(sec, "FreeContextBuffer");
    pfn_DeleteSecurityContext fn_dsc = (pfn_DeleteSecurityContext)GetProcAddress(sec, "DeleteSecurityContext");
    pfn_FreeCredentialsHandle fn_fch = (pfn_FreeCredentialsHandle)GetProcAddress(sec, "FreeCredentialsHandle");
    CHECK(fn_acq && fn_isc && fn_asc && fn_qca && fn_qtok && fn_exp && fn_fcb && fn_dsc && fn_fch, "secur32 exports");
    if (!fn_acq || !fn_isc || !fn_asc || !fn_qca || !fn_qtok || !fn_exp || !fn_fcb || !fn_dsc || !fn_fch) return;

    SEC_HANDLE_ ccred = {0,0}, scred = {0,0}, cctx = {0,0}, sctx = {0,0};
    LARGE_INTEGER ts;
    CHECK(fn_acq(NULL, "NTLM", 2 /* OUTBOUND */, NULL, NULL, NULL, NULL, &ccred, &ts) == 0, "NTLM client cred");
    CHECK(fn_acq(NULL, "NTLM", 1 /* INBOUND */, NULL, NULL, NULL, NULL, &scred, &ts) == 0, "NTLM server cred");

    BYTE b1[4096], b2[4096], b3[4096];
    SEC_BUF_ sb1 = { sizeof(b1), 2, b1 }, sb2 = { sizeof(b2), 2, b2 }, sb3 = { sizeof(b3), 2, b3 };
    SEC_BUF_DESC_ d1 = { 0, 1, &sb1 }, d2 = { 0, 1, &sb2 }, d3 = { 0, 1, &sb3 };
    ULONG ca = 0, sa = 0;
    LONG r1 = fn_isc(&ccred, NULL, "localhost", 0x10 /* INTEGRITY */, 0, 0x10, NULL, 0, &cctx, &d1, &ca, &ts);
    LONG r2 = fn_asc(&scred, NULL, &d1, 0, 0x10, &sctx, &d2, &sa, &ts);
    LONG r3 = fn_isc(&ccred, &cctx, "localhost", 0x10, 0, 0x10, &d2, 0, &cctx, &d3, &ca, &ts);
    LONG r4 = fn_asc(&scred, &sctx, &d3, 0, 0x10, &sctx, NULL, &sa, &ts);
    CHECK(r1 >= 0 && r2 >= 0 && r3 == 0 && r4 == 0, "NTLM loopback handshake (%ld %ld %ld %ld)", r1, r2, r3, r4);

    if (r4 == 0) {
        CHECK(fn_qca(&sctx, 9 /* SECPKG_ATTR_SESSION_KEY */, ro_page) != 0, "QueryContextAttributes SESSION_KEY RO fails");
        CHECK(fn_qtok(&sctx, (HANDLE *)ro_page) != 0, "QuerySecurityContextToken RO fails");
        CHECK(fn_exp(&sctx, 0, (SEC_BUF_ *)ro_page, NULL) != 0, "ExportSecurityContext RO fails");

        FlipCtx fc;
        HANDLE fth = start_flipper(&fc, flip_page);
        for (int i = 0; i < 120; i++) {
            typedef struct { ULONG len; BYTE *key; } SESS_KEY_;
            if (fn_qca(&sctx, 9, flip_page) == 0) {
                SESS_KEY_ sk = *(SESS_KEY_ *)flip_page;
                if (sk.key) fn_fcb(sk.key);
            }
            if (fn_qtok(&sctx, (HANDLE *)flip_page) == 0) {
                HANDLE t = *(HANDLE *)flip_page;
                if (t) CloseHandle(t);
            }
            SEC_BUF_ *eb = (SEC_BUF_ *)flip_page;
            HANDLE *et = (HANDLE *)((BYTE *)flip_page + 64);
            if (fn_exp(&sctx, 0, eb, et) == 0) {
                SEC_BUF_ cpy = *eb;
                HANDLE tc = *et;
                if (cpy.pvBuffer) fn_fcb(cpy.pvBuffer);
                if (tc) CloseHandle(tc);
            }
        }
        stop_flipper(&fc, fth);
    }

    fn_dsc(&cctx);
    fn_dsc(&sctx);
    fn_fch(&ccred);
    fn_fch(&scred);
}

/* =========================================================================
 * 8. P2: Registry (RegLoadAppKeyW), LZ/OpenFile, SHCore, RTWorkQ, IdleTask, RtlpNtCreateKey, WIC
 * ========================================================================= */
typedef LONG (WINAPI *pfn_RegLoadAppKeyW)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);
typedef int (WINAPI *pfn_LZOpenFileA)(LPSTR, LPOFSTRUCT, WORD);
typedef void (WINAPI *pfn_LZClose)(INT);
typedef HRESULT (WINAPI *pfn_RegisterScaleChangeEvent)(HANDLE, DWORD_PTR *);
typedef HRESULT (WINAPI *pfn_UnregisterScaleChangeEvent)(DWORD_PTR);
typedef BOOL (WINAPI *pfn_SHCreateThreadWithHandle)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
typedef HRESULT (WINAPI *pfn_RtwqStartup)(void);
typedef HRESULT (WINAPI *pfn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *pfn_RtwqJoinWorkQueue)(DWORD, HANDLE, HANDLE *);
typedef HRESULT (WINAPI *pfn_RtwqUnjoinWorkQueue)(DWORD, HANDLE);
typedef DWORD (WINAPI *pfn_RegisterIdleTask)(DWORD, HANDLE *, HANDLE *, HANDLE *);
typedef void (WINAPI *pfn_UnregisterIdleTask)(HANDLE, HANDLE, HANDLE);
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef LONG (WINAPI *pfn_RtlpNtCreateKey)(HANDLE *, DWORD, const OA_ *, ULONG, const USTR_ *, ULONG *);

static DWORD WINAPI noop_thread(void *arg) { (void)arg; return 0; }

static void test_p2_rollbacks(void *ro_page, void *flip_page)
{
    /* RegLoadAppKeyW */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        pfn_RegLoadAppKeyW fn_lak = (pfn_RegLoadAppKeyW)GetProcAddress(adv, "RegLoadAppKeyW");
        if (fn_lak) {
            WCHAR td[MAX_PATH], hp[MAX_PATH];
            GetTempPathW(MAX_PATH, td);
            GetTempFileNameW(td, L"apk", 0, hp);
            DeleteFileW(hp);
            CHECK(fn_lak(hp, (PHKEY)ro_page, KEY_READ | KEY_WRITE, 0, 0) != ERROR_SUCCESS, "RegLoadAppKeyW RO fails");
            HKEY hk = NULL;
            if (fn_lak(hp, &hk, KEY_READ | KEY_WRITE, 0, 0) == ERROR_SUCCESS && hk) {
                RegCloseKey(hk);
            }
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 60; i++) {
                if (fn_lak(hp, (PHKEY)flip_page, KEY_READ | KEY_WRITE, 0, 0) == ERROR_SUCCESS) {
                    HKEY k = *(HKEY *)flip_page;
                    if (k) RegCloseKey(k);
                }
            }
            stop_flipper(&fc, fth);
            DeleteFileW(hp);
        }

        /* RegisterIdleTask */
        pfn_RegisterIdleTask fn_rit = (pfn_RegisterIdleTask)GetProcAddress(adv, "RegisterIdleTask");
        pfn_UnregisterIdleTask fn_uit = (pfn_UnregisterIdleTask)GetProcAddress(adv, "UnregisterIdleTask");
        if (fn_rit && fn_uit) {
            HANDLE a = NULL, b = NULL;
            CHECK(fn_rit(1, (HANDLE *)ro_page, &a, &b) != ERROR_SUCCESS, "RegisterIdleTask RO fails");
            HANDLE it = NULL, s1 = NULL, s2 = NULL;
            CHECK(fn_rit(1, &it, &s1, &s2) == ERROR_SUCCESS && it && s1 && s2, "RegisterIdleTask normal");
            if (it) fn_uit(it, s1, s2);
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 80; i++) {
                HANDLE *p0 = (HANDLE *)flip_page;
                HANDLE *p1 = p0 + 1;
                HANDLE *p2 = p0 + 2;
                if (fn_rit(1, p0, p1, p2) == ERROR_SUCCESS) {
                    fn_uit(*p0, *p1, *p2);
                }
            }
            stop_flipper(&fc, fth);
        }
    }

    /* OpenFile / LZOpenFileA */
    {
        char td[MAX_PATH], fp[MAX_PATH];
        GetTempPathA(MAX_PATH, td);
        GetTempFileNameA(td, "lzf", 0, fp);
        CHECK(OpenFile(fp, (LPOFSTRUCT)ro_page, OF_READ) == HFILE_ERROR, "OpenFile RO fails");
        HMODULE lz = LoadLibraryA("lz32.dll");
        pfn_LZOpenFileA fn_lzo = lz ? (pfn_LZOpenFileA)GetProcAddress(lz, "LZOpenFileA") : NULL;
        pfn_LZClose fn_lzc = lz ? (pfn_LZClose)GetProcAddress(lz, "LZClose") : NULL;
        if (fn_lzo && fn_lzc) {
            CHECK(fn_lzo(fp, (LPOFSTRUCT)ro_page, OF_READ) < 0, "LZOpenFileA RO fails");
        }
        FlipCtx fc;
        HANDLE fth = start_flipper(&fc, flip_page);
        for (int i = 0; i < 80; i++) {
            HFILE hf = OpenFile(fp, (LPOFSTRUCT)flip_page, OF_READ);
            if (hf != HFILE_ERROR) CloseHandle((HANDLE)(INT_PTR)hf);
            if (fn_lzo && fn_lzc) {
                int lf = fn_lzo(fp, (LPOFSTRUCT)flip_page, OF_READ);
                if (lf >= 0) fn_lzc(lf);
            }
        }
        stop_flipper(&fc, fth);
        DeleteFileA(fp);
    }

    /* SHCore */
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (shc) {
        pfn_RegisterScaleChangeEvent fn_rsce = (pfn_RegisterScaleChangeEvent)GetProcAddress(shc, "RegisterScaleChangeEvent");
        pfn_UnregisterScaleChangeEvent fn_usce = (pfn_UnregisterScaleChangeEvent)GetProcAddress(shc, "UnregisterScaleChangeEvent");
        pfn_SHCreateThreadWithHandle fn_shct = (pfn_SHCreateThreadWithHandle)GetProcAddress(shc, "SHCreateThreadWithHandle");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (fn_rsce && fn_usce && ev) {
            CHECK(FAILED(fn_rsce(ev, (DWORD_PTR *)ro_page)), "RegisterScaleChangeEvent RO fails");
            DWORD_PTR ck = 0;
            CHECK(SUCCEEDED(fn_rsce(ev, &ck)) && ck != 0, "RegisterScaleChangeEvent normal");
            if (ck) CHECK(SUCCEEDED(fn_usce(ck)), "UnregisterScaleChangeEvent normal");
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 120; i++) {
                if (SUCCEEDED(fn_rsce(ev, (DWORD_PTR *)flip_page))) {
                    DWORD_PTR c = *(DWORD_PTR *)flip_page;
                    if (c) fn_usce(c);
                }
            }
            stop_flipper(&fc, fth);
        }
        if (ev) CloseHandle(ev);
        if (fn_shct) {
            CHECK(!fn_shct(noop_thread, NULL, 0, NULL, (HANDLE *)ro_page), "SHCreateThreadWithHandle RO fails");
            HANDLE th = NULL;
            CHECK(fn_shct(noop_thread, NULL, 0, NULL, &th) && th != NULL, "SHCreateThreadWithHandle normal");
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        }
    }

    /* RTWorkQ */
    HMODULE rtw = LoadLibraryA("rtworkq.dll");
    if (rtw) {
        pfn_RtwqStartup fn_st = (pfn_RtwqStartup)GetProcAddress(rtw, "RtwqStartup");
        pfn_RtwqShutdown fn_sh = (pfn_RtwqShutdown)GetProcAddress(rtw, "RtwqShutdown");
        pfn_RtwqJoinWorkQueue fn_jn = (pfn_RtwqJoinWorkQueue)GetProcAddress(rtw, "RtwqJoinWorkQueue");
        pfn_RtwqUnjoinWorkQueue fn_uj = (pfn_RtwqUnjoinWorkQueue)GetProcAddress(rtw, "RtwqUnjoinWorkQueue");
        if (fn_st && fn_sh && fn_jn && fn_uj && SUCCEEDED(fn_st())) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(FAILED(fn_jn(1, ev, (HANDLE *)ro_page)), "RtwqJoinWorkQueue RO fails");
            HANDLE ck = NULL;
            if (SUCCEEDED(fn_jn(1, ev, &ck)) && ck) {
                CHECK(SUCCEEDED(fn_uj(1, ck)), "RtwqUnjoinWorkQueue normal");
            }
            FlipCtx fc;
            HANDLE fth = start_flipper(&fc, flip_page);
            for (int i = 0; i < 120; i++) {
                if (SUCCEEDED(fn_jn(1, ev, (HANDLE *)flip_page))) {
                    HANDLE c = *(HANDLE *)flip_page;
                    if (c) fn_uj(1, c);
                }
            }
            stop_flipper(&fc, fth);
            if (ev) CloseHandle(ev);
            fn_sh();
        }
    }

    /* NTDLL RtlpNtCreateKey */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        pfn_RtlpNtCreateKey fn_ck = (pfn_RtlpNtCreateKey)GetProcAddress(nt, "RtlpNtCreateKey");
        if (fn_ck) {
            WCHAR kbuf[] = L"Software\\TitaniaSibPoke1440";
            USTR_ us = { (USHORT)(wcslen(kbuf) * 2), (USHORT)(wcslen(kbuf) * 2 + 2), kbuf };
            HKEY hcu = NULL;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, NULL, 0, KEY_ALL_ACCESS, &hcu) == ERROR_SUCCESS && hcu) {
                OA_ oa = { sizeof(OA_), hcu, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
                ULONG disp = 0;
                CHECK(fn_ck((HANDLE *)ro_page, KEY_ALL_ACCESS, &oa, 0, NULL, &disp) != 0, "RtlpNtCreateKey RO retkey fails");
                HANDLE kh = NULL;
                if (fn_ck(&kh, KEY_ALL_ACCESS, &oa, 0, NULL, &disp) == 0 && kh) {
                    CloseHandle(kh);
                }
                FlipCtx fc;
                HANDLE fth = start_flipper(&fc, flip_page);
                for (int i = 0; i < 80; i++) {
                    HANDLE *pk = (HANDLE *)flip_page;
                    ULONG *pd = (ULONG *)((BYTE *)flip_page + 32);
                    if (fn_ck(pk, KEY_ALL_ACCESS, &oa, 0, NULL, pd) == 0) {
                        HANDLE h = *pk;
                        if (h) CloseHandle(h);
                    }
                }
                stop_flipper(&fc, fth);
                RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaSibPoke1440");
                RegCloseKey(hcu);
            }
        }
    }

    /* WIC Encoder::CreateNewFrame */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        IWICImagingFactory *fac = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IWICImagingFactory, (void **)&fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "WICImagingFactory");
        if (fac) {
            IWICBitmapEncoder *enc = NULL;
            IWICStream *stm = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
            if (SUCCEEDED(hr) && enc) {
                hr = IWICImagingFactory_CreateStream(fac, &stm);
                if (SUCCEEDED(hr) && stm) {
                    BYTE mem[4096];
                    IWICStream_InitializeFromMemory(stm, mem, sizeof(mem));
                    IWICBitmapEncoder_Initialize(enc, (IStream *)stm, WICBitmapEncoderNoCache);
                    IWICBitmapFrameEncode *fe = NULL;
                    CHECK(FAILED(IWICBitmapEncoder_CreateNewFrame(enc, (IWICBitmapFrameEncode **)ro_page, NULL)), "WIC CreateNewFrame RO out fails");
                    CHECK(FAILED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, (IPropertyBag2 **)ro_page)), "WIC CreateNewFrame RO opts fails");
                    CHECK(fe == NULL, "WIC CreateNewFrame RO opts leaves fe NULL");
                    IPropertyBag2 *bag = NULL;
                    hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag);
                    CHECK(SUCCEEDED(hr) && fe != NULL && bag != NULL, "WIC CreateNewFrame normal");
                    if (bag) IPropertyBag2_Release(bag);
                    if (fe) IWICBitmapFrameEncode_Release(fe);
                    IWICStream_Release(stm);
                }
                IWICBitmapEncoder_Release(enc);
            }
            IWICImagingFactory_Release(fac);
        }
        CoUninitialize();
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && flip_page, "VirtualAlloc test pages");
    if (!ro_page || !flip_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_backup_rw(ro_page, flip_page);
    test_ums(ro_page, flip_page);
    test_pseudoconsole(ro_page, flip_page);
    test_tdh(ro_page, flip_page);
    test_dns_usp_pss_spool(ro_page, flip_page);
    test_rpc_ee(ro_page, flip_page);
    test_schannel_ntlm(ro_page, flip_page);
    test_p2_rollbacks(ro_page, flip_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(flip_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_SIB_POKE_ROLLBACK_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_SIB_POKE_ROLLBACK_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
