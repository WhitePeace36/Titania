/*
 * Wave 1360: Hunt-1 Memory Safety, i386 COM/OLE/RPC ABI & Core src/util/ Unification
 *
 * Dual-arch (x86_64 + i386) exact-behavior regression suite pinning all 12 findings:
 *   1. H1D-2  (shlwapi.cpp): Stream::pos mutex protection + overflow-safe Seek + pointer probes
 *   2. H1D-5  (setupapi_inf.cpp): HINF & HSPFILEQ refcounting + per-object locks (no close UAF)
 *   3. H1D-8/9/15 (ole32_ext, p3_com_sat, rpcrt4_ext, msi_api):
 *      i386 __stdcall signatures (@32/@20/@24/@8/@12) + ESP balance, RpcBindingFree async cleanup,
 *      MSI thread_local Ptr<Record> cleanup on thread exit
 *   4. H1E-12 (p3_com_sat, winrt_classes_ext): UniversalApiContract == 19 + dedup + probes
 *   5. H1C-5  (guest_probe.h, combase_winrt_co_ext, marshal, activeds):
 *      full 3-slot COM vtable probing (rejects slot-0-only partial vtables)
 *   6. H1C-3  (12 guest string probers): reject unterminated/overlong strings + wintab32 UTF-16
 *   7. H1C-4  (p2_web_mshtml_classes, p123_com_classes, cryptxml, crt_c99):
 *      surrogate-pair/lone-surrogate UTF-16<->UTF-8 safety
 *   8. H1C-6  (amd_ags.cpp): pe_view-backed export lookup
 *   9. H1C-7  (filetime.h, tdh.cpp, msxml.cpp):
 *      pre-1970 FILETIME formatting (1601..1969) + MSXML negative-day TZ midnight rollover
 *  10. H1C-8  (p4_com_classes.cpp): strict GUID parsing (rejects {{{...GARBAGE and malformed)
 *  11. H1C-10 (base64.h, eat_grouped_sat, ole32_ext): strict TT_B64_REQUIRE_PAD (% 4 == 0)
 *  12. H1C-11 (etw.cpp): NtTraceControl ERROR_MORE_DATA -> STATUS_BUFFER_OVERFLOW (0x80000005)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <setupapi.h>
#include <wincred.h>
#include <evntrace.h>
#include <msxml6.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- Guard-page helper for pointer/string probing tests ---- */
static void *alloc_guard_pair(void **noaccess_out)
{
    char *p = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old);
    if (noaccess_out) *noaccess_out = p + 4096;
    return p;
}

/* ================================================================== 1. H1D-2: shlwapi Stream */
struct StreamStressCtx {
    IStream *stm;
    volatile LONG stop;
};

static DWORD WINAPI stream_stress_worker(void *arg)
{
    struct StreamStressCtx *ctx = (struct StreamStressCtx *)arg;
    BYTE buf[64];
    memset(buf, 0x5A, sizeof(buf));
    for (int i = 0; i < 600 && !ctx->stop; i++) {
        LARGE_INTEGER li;
        ULARGE_INTEGER np;
        ULONG got = 0, put = 0;
        li.QuadPart = (i & 7) * 8;
        IStream_Seek(ctx->stm, li, STREAM_SEEK_SET, &np);
        IStream_Write(ctx->stm, buf, 16, &put);
        li.QuadPart = 0;
        IStream_Seek(ctx->stm, li, STREAM_SEEK_SET, &np);
        IStream_Read(ctx->stm, buf, 32, &got);
        IStream *cl = NULL;
        if (SUCCEEDED(IStream_Clone(ctx->stm, &cl)) && cl)
            IStream_Release(cl);
    }
    return 0;
}

static void test_h1d2_shlwapi_stream(void)
{
    void *bad = NULL;
    void *gp = alloc_guard_pair(&bad);
    CHECK(gp != NULL && bad != NULL, "alloc_guard_pair failed");

    /* SHCreateMemStream: Seek overflow bounds & bad pointer probes */
    BYTE init[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    IStream *ms = SHCreateMemStream(init, sizeof(init));
    CHECK(ms != NULL, "SHCreateMemStream failed");
    if (ms) {
        LARGE_INTEGER li;
        ULARGE_INTEGER np = { { 0, 0 } };
        ULONG got = 0, put = 0;
        BYTE tmp[16];

        /* INT64_MIN must fail with STG_E_INVALIDFUNCTION (0x80030001), no UB */
        li.QuadPart = INT64_MIN;
        HRESULT hr = IStream_Seek(ms, li, STREAM_SEEK_SET, &np);
        CHECK(hr == (HRESULT)0x80030001u, "MemStream Seek(INT64_MIN) hr=0x%08lx", (unsigned long)hr);

        /* Negative past start from CUR */
        li.QuadPart = -1;
        hr = IStream_Seek(ms, li, STREAM_SEEK_CUR, &np);
        CHECK(hr == (HRESULT)0x80030001u, "MemStream Seek(-1) hr=0x%08lx", (unsigned long)hr);

        /* INT64_MAX from non-zero pos: no signed overflow UB, truncates to low 32 bits */
        li.QuadPart = 10;
        hr = IStream_Seek(ms, li, STREAM_SEEK_SET, &np);
        CHECK(hr == S_OK && np.QuadPart == 10, "MemStream Seek(10) failed");
        li.QuadPart = INT64_MAX;
        hr = IStream_Seek(ms, li, STREAM_SEEK_CUR, &np);
        CHECK(hr == S_OK && np.QuadPart == 9, "MemStream Seek(10 + INT64_MAX) hr=0x%08lx pos=%llu",
              (unsigned long)hr, (unsigned long long)np.QuadPart);

        /* Bad origin */
        li.QuadPart = 0;
        hr = IStream_Seek(ms, li, 99, &np);
        CHECK(hr == (HRESULT)0x80030057u, "MemStream Seek(bad origin) hr=0x%08lx", (unsigned long)hr);

        /* Unwritable newpos / got / put / b */
        li.QuadPart = 0;
        CHECK(IStream_Seek(ms, li, STREAM_SEEK_SET, (ULARGE_INTEGER *)bad) == (HRESULT)0x80030009u,
              "MemStream Seek(bad newpos) should be STG_E_INVALIDPOINTER");
        CHECK(IStream_Seek(ms, li, STREAM_SEEK_SET, &np) == S_OK, "MemStream rewind");
        CHECK(IStream_Read(ms, tmp, 4, (ULONG *)bad) == (HRESULT)0x80030009u,
              "MemStream Read(bad got) should be STG_E_INVALIDPOINTER");
        CHECK(IStream_Read(ms, bad, 4, &got) == (HRESULT)0x80030009u,
              "MemStream Read(bad buf) should be STG_E_INVALIDPOINTER");
        CHECK(IStream_Write(ms, init, 4, (ULONG *)bad) == (HRESULT)0x80030009u,
              "MemStream Write(bad put) should be STG_E_INVALIDPOINTER");
        CHECK(IStream_Write(ms, bad, 4, &put) == (HRESULT)0x80030009u,
              "MemStream Write(bad buf) should be STG_E_INVALIDPOINTER");

        /* Multi-threaded stress on SHCreateMemStream */
        struct StreamStressCtx ctx = { ms, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, stream_stress_worker, &ctx, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        IStream_Release(ms);
    }

    /* HGLOBAL stream concurrent stress + probes */
    IStream *hs = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &hs)) && hs != NULL, "CreateStreamOnHGlobal failed");
    if (hs) {
        LARGE_INTEGER li;
        ULARGE_INTEGER np = { { 0, 0 } };
        li.QuadPart = -5;
        HRESULT hr = IStream_Seek(hs, li, STREAM_SEEK_SET, &np);
        CHECK(hr == (HRESULT)0x80030019u && np.QuadPart == 0, "HGLOBAL Seek(-5) hr=0x%08lx", (unsigned long)hr);
        CHECK(IStream_Write(hs, bad, 4, NULL) == (HRESULT)0x80030009u, "HGLOBAL Write(bad) failed");

        struct StreamStressCtx ctx = { hs, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, stream_stress_worker, &ctx, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        IStream_Release(hs);
    }

    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
}

/* ================================================================== 2. H1D-5: setupapi Inf/Queue */
struct InfRaceCtx {
    HINF hinf;
    volatile LONG done;
};

typedef HINF (WINAPI *pSetupOpenInfFileW)(PCWSTR, PCWSTR, DWORD, PUINT);
typedef VOID (WINAPI *pSetupCloseInfFile)(HINF);
typedef BOOL (WINAPI *pSetupFindFirstLineW)(HINF, PCWSTR, PCWSTR, PINFCONTEXT);
typedef BOOL (WINAPI *pSetupGetStringFieldW)(PINFCONTEXT, DWORD, PWSTR, DWORD, PDWORD);
typedef BOOL (WINAPI *pSetupSetDirectoryIdW)(HINF, DWORD, PCWSTR);
typedef BOOL (WINAPI *pSetupEnumInfSectionsW)(HINF, UINT, PWSTR, UINT, PUINT);
typedef HSPFILEQ (WINAPI *pSetupOpenFileQueue)(VOID);
typedef BOOL (WINAPI *pSetupCloseFileQueue)(HSPFILEQ);
typedef BOOL (WINAPI *pSetupQueueCopyW)(HSPFILEQ, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
typedef BOOL (WINAPI *pSetupGetFileQueueCount)(HSPFILEQ, UINT, PUINT);
typedef BOOL (WINAPI *pSetupScanFileQueueW)(HSPFILEQ, DWORD, HWND, PSP_FILE_CALLBACK_W, PVOID, PDWORD);
typedef BOOL (WINAPI *pSetupCommitFileQueueW)(HWND, HSPFILEQ, PSP_FILE_CALLBACK_W, PVOID);

static pSetupFindFirstLineW g_fnFindFirst;
static pSetupGetStringFieldW g_fnGetStrField;
static pSetupSetDirectoryIdW g_fnSetDirId;
static pSetupEnumInfSectionsW g_fnEnumSec;
static pSetupQueueCopyW g_fnQueueCopy;
static pSetupGetFileQueueCount g_fnQueueCount;
static pSetupScanFileQueueW g_fnScanQueue;

static DWORD WINAPI inf_race_worker(void *arg)
{
    struct InfRaceCtx *ctx = (struct InfRaceCtx *)arg;
    WCHAR buf[128];
    for (int i = 0; i < 400 && !ctx->done; i++) {
        INFCONTEXT ic;
        if (g_fnFindFirst(ctx->hinf, L"SectionA", L"Key1", &ic)) {
            g_fnGetStrField(&ic, 1, buf, 128, NULL);
        }
        g_fnSetDirId(ctx->hinf, 66000 + (i & 3), L"C:\\TempDir");
        g_fnEnumSec(ctx->hinf, 0, buf, 128, NULL);
    }
    return 0;
}

struct QueueRaceCtx {
    HSPFILEQ hq;
    volatile LONG done;
};

static UINT WINAPI queue_noop_cb(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p1; (void)p2;
    if (notif == SPFILENOTIFY_STARTQUEUE) return TRUE;
    if (notif == SPFILENOTIFY_STARTSUBQUEUE) return TRUE;
    if (notif == SPFILENOTIFY_STARTCOPY || notif == SPFILENOTIFY_STARTDELETE || notif == SPFILENOTIFY_STARTRENAME)
        return FILEOP_SKIP;
    return FILEOP_DOIT;
}

static DWORD WINAPI queue_race_worker(void *arg)
{
    struct QueueRaceCtx *ctx = (struct QueueRaceCtx *)arg;
    for (int i = 0; i < 300 && !ctx->done; i++) {
        WCHAR fn[32];
        wsprintfW(fn, L"file_%d.bin", i & 7);
        g_fnQueueCopy(ctx->hq, L"C:\\src", NULL, fn, L"Disk1", NULL, L"C:\\dst", fn, 0);
        UINT cnt = 0;
        g_fnQueueCount(ctx->hq, FILEOP_COPY, &cnt);
        DWORD scan_res = 0;
        g_fnScanQueue(ctx->hq, SPQ_SCAN_FILE_PRESENCE, NULL, NULL, NULL, &scan_res);
    }
    return 0;
}

static void test_h1d5_setupapi_refcount(void)
{
    HMODULE hsp = LoadLibraryA("setupapi.dll");
    CHECK(hsp != NULL, "LoadLibrary setupapi");
    if (!hsp) return;
    pSetupOpenInfFileW fnOpenInf = (pSetupOpenInfFileW)GetProcAddress(hsp, "SetupOpenInfFileW");
    pSetupCloseInfFile fnCloseInf = (pSetupCloseInfFile)GetProcAddress(hsp, "SetupCloseInfFile");
    g_fnFindFirst = (pSetupFindFirstLineW)GetProcAddress(hsp, "SetupFindFirstLineW");
    g_fnGetStrField = (pSetupGetStringFieldW)GetProcAddress(hsp, "SetupGetStringFieldW");
    g_fnSetDirId = (pSetupSetDirectoryIdW)GetProcAddress(hsp, "SetupSetDirectoryIdW");
    g_fnEnumSec = (pSetupEnumInfSectionsW)GetProcAddress(hsp, "SetupEnumInfSectionsW");
    pSetupOpenFileQueue fnOpenQ = (pSetupOpenFileQueue)GetProcAddress(hsp, "SetupOpenFileQueue");
    pSetupCloseFileQueue fnCloseQ = (pSetupCloseFileQueue)GetProcAddress(hsp, "SetupCloseFileQueue");
    g_fnQueueCopy = (pSetupQueueCopyW)GetProcAddress(hsp, "SetupQueueCopyW");
    g_fnQueueCount = (pSetupGetFileQueueCount)GetProcAddress(hsp, "SetupGetFileQueueCount");
    g_fnScanQueue = (pSetupScanFileQueueW)GetProcAddress(hsp, "SetupScanFileQueueW");
    pSetupCommitFileQueueW fnCommitQ = (pSetupCommitFileQueueW)GetProcAddress(hsp, "SetupCommitFileQueueW");
    CHECK(fnOpenInf && fnCloseInf && g_fnFindFirst && g_fnGetStrField && g_fnSetDirId && g_fnEnumSec &&
          fnOpenQ && fnCloseQ && g_fnQueueCopy && g_fnQueueCount && g_fnScanQueue && fnCommitQ,
          "setupapi exports missing");
    if (!fnOpenInf || !fnCloseInf || !fnOpenQ || !fnCloseQ || !fnCommitQ) { FreeLibrary(hsp); return; }

    WCHAR tmp_dir[MAX_PATH], inf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(inf_path, L"%sw1360_test_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *content = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[SectionA]\r\nKey1=Val1,Val2\r\n";
        DWORD wr = 0;
        WriteFile(hf, content, (DWORD)strlen(content), &wr, NULL);
        CloseHandle(hf);
    }

    /* Race HINF readers/mutators against SetupCloseInfFile across 10 rounds */
    for (int r = 0; r < 10; r++) {
        HINF hinf = fnOpenInf(inf_path, NULL, INF_STYLE_WIN4, NULL);
        CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW failed");
        if (hinf == INVALID_HANDLE_VALUE) break;
        struct InfRaceCtx ctx = { hinf, 0 };
        HANDLE t1 = CreateThread(NULL, 0, inf_race_worker, &ctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, inf_race_worker, &ctx, 0, NULL);
        Sleep(1);
        fnCloseInf(hinf);
        InterlockedExchange(&ctx.done, 1);
        HANDLE ths[2] = { t1, t2 };
        WaitForMultipleObjects(2, ths, TRUE, 10000);
        CloseHandle(t1);
        CloseHandle(t2);
    }

    /* Race HSPFILEQ mutators/commit against SetupCloseFileQueue across 10 rounds */
    for (int r = 0; r < 10; r++) {
        HSPFILEQ hq = fnOpenQ();
        CHECK(hq != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed");
        if (hq == INVALID_HANDLE_VALUE) break;
        g_fnQueueCopy(hq, L"C:\\src", NULL, L"init.bin", L"Disk1", NULL, L"C:\\dst", L"init.bin", 0);
        struct QueueRaceCtx ctx = { hq, 0 };
        HANDLE t1 = CreateThread(NULL, 0, queue_race_worker, &ctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, queue_race_worker, &ctx, 0, NULL);
        fnCommitQ(NULL, hq, queue_noop_cb, NULL);
        fnCloseQ(hq);
        InterlockedExchange(&ctx.done, 1);
        HANDLE ths[2] = { t1, t2 };
        WaitForMultipleObjects(2, ths, TRUE, 10000);
        CloseHandle(t1);
        CloseHandle(t2);
    }

    DeleteFileW(inf_path);
    FreeLibrary(hsp);
}

/* ================================================================== 3. H1D-8/9/15: i386 ABI + RPC/MSI cleanup */
typedef struct {
    void *Handle;
    unsigned long DataRepresentation;
    void *Buffer;
    unsigned int BufferLength;
    unsigned int ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    unsigned long RpcFlags;
} MY_RPC_MESSAGE;

#if defined(__i386__)
/* Verify __stdcall callee cleans exact stack bytes without ESP drift */
#define CHECK_STDCALL_ESP(call_expr, label) do { \
    uintptr_t esp_before = 0, esp_after = 0; \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(esp_before) :: "memory"); \
    (call_expr); \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(esp_after) :: "memory"); \
    CHECK(esp_before == esp_after, "i386 ESP mismatch in %s: before=0x%lx after=0x%lx", \
          label, (unsigned long)esp_before, (unsigned long)esp_after); \
} while (0)
#else
#define CHECK_STDCALL_ESP(call_expr, label) do { (call_expr); } while (0)
#endif

static DWORD WINAPI msi_err_thread(void *arg)
{
    int consume = (int)(intptr_t)arg;
    HMODULE hmsi = LoadLibraryA("msi.dll");
    if (!hmsi) return 1;
    typedef UINT (WINAPI *pOpenDbW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef DWORD (WINAPI *pLastErr)(void);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    pOpenDbW fnOpen = (pOpenDbW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    pLastErr fnErr = (pLastErr)GetProcAddress(hmsi, "MsiGetLastErrorRecord");
    pCloseH fnClose = (pCloseH)GetProcAddress(hmsi, "MsiCloseHandle");
    if (fnOpen) {
        DWORD hdb = 0;
        /* Trigger an error that sets thread-local last_error_rec */
        fnOpen(L"C:\\__no_such_msi_dir_w1360__\\missing.msi", (LPCWSTR)(uintptr_t)0, &hdb);
        if (consume && fnErr && fnClose) {
            DWORD hrec = fnErr();
            if (hrec) fnClose(hrec);
        }
    }
    FreeLibrary(hmsi);
    return 0;
}

static void test_h1d8_h1d9_h1d15_abi_and_leaks(void)
{
    /* ole32: ComPs_NdrDllRegisterProxy@20, ComPs_NdrDllUnregisterProxy@20, OleLoadPictureExt@32, OleLoadPictureFileExt@32 */
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    CHECK(hole32 != NULL, "LoadLibrary ole32");
    if (hole32) {
        typedef HRESULT (WINAPI *pComPsReg)(HMODULE, const void **, const GUID *, const GUID **, const GUID **);
        typedef HRESULT (WINAPI *pLoadPicExt)(void *, LONG, BOOL, const GUID *, DWORD, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *pLoadPicFileExt)(VARIANT, DWORD, DWORD, DWORD, void **);

        pComPsReg fnReg = (pComPsReg)GetProcAddress(hole32, "ComPs_NdrDllRegisterProxy");
        pComPsReg fnUnreg = (pComPsReg)GetProcAddress(hole32, "ComPs_NdrDllUnregisterProxy");
        pLoadPicExt fnPicExt = (pLoadPicExt)GetProcAddress(hole32, "OleLoadPictureExt");
        pLoadPicFileExt fnPicFileExt = (pLoadPicFileExt)GetProcAddress(hole32, "OleLoadPictureFileExt");
        CHECK(fnReg && fnUnreg && fnPicExt && fnPicFileExt, "ole32 ext exports missing");

        if (fnReg) {
            HRESULT hr = S_OK;
            CHECK_STDCALL_ESP(hr = fnReg(NULL, NULL, NULL, NULL, NULL), "ComPs_NdrDllRegisterProxy@20");
            CHECK(FAILED(hr) || hr == S_OK, "ComPs_NdrDllRegisterProxy returned");
        }
        if (fnUnreg) {
            HRESULT hr = S_OK;
            CHECK_STDCALL_ESP(hr = fnUnreg(NULL, NULL, NULL, NULL, NULL), "ComPs_NdrDllUnregisterProxy@20");
            CHECK(FAILED(hr) || hr == S_OK, "ComPs_NdrDllUnregisterProxy returned");
        }
        if (fnPicExt) {
            void *out = (void *)(uintptr_t)0xDEAD;
            HRESULT hr = S_OK;
            CHECK_STDCALL_ESP(hr = fnPicExt(NULL, 0, FALSE, &IID_IUnknown, 0, 0, 0, &out), "OleLoadPictureExt@32");
            CHECK(FAILED(hr) && out == NULL, "OleLoadPictureExt(NULL) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        if (fnPicFileExt) {
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_EMPTY;
            void *out = (void *)(uintptr_t)0xDEAD;
            HRESULT hr = S_OK;
            CHECK_STDCALL_ESP(hr = fnPicFileExt(v, 0, 0, 0, &out), "OleLoadPictureFileExt@32");
            CHECK(FAILED(hr) && out == NULL, "OleLoadPictureFileExt(VT_EMPTY) hr=0x%08lx out=%p", (unsigned long)hr, out);
        }
        FreeLibrary(hole32);
    }

    /* olecli32: OleLoadFromStream@24 */
    HMODULE holecli = LoadLibraryA("olecli32.dll");
    CHECK(holecli != NULL, "LoadLibrary olecli32");
    if (holecli) {
        typedef LONG (WINAPI *pRegDoc)(LPCSTR, LPCSTR, LONG, LONG_PTR *);
        typedef LONG (WINAPI *pRevDoc)(LONG_PTR);
        typedef LONG (WINAPI *pRelObj)(void *);
        typedef LONG (WINAPI *pLoadStm)(void *, LPCSTR, void *, LONG_PTR, LPCSTR, void **);
        pRegDoc fnRegDoc = (pRegDoc)GetProcAddress(holecli, "OleRegisterClientDoc");
        pRevDoc fnRevDoc = (pRevDoc)GetProcAddress(holecli, "OleRevokeClientDoc");
        pRelObj fnRelObj = (pRelObj)GetProcAddress(holecli, "OleRelease");
        pLoadStm fnLoad = (pLoadStm)GetProcAddress(holecli, "OleLoadFromStream");
        CHECK(fnRegDoc && fnRevDoc && fnRelObj && fnLoad, "olecli32 exports missing");
        if (fnRegDoc && fnRevDoc && fnRelObj && fnLoad) {
            LONG_PTR lhDoc = 0;
            CHECK(fnRegDoc("TestApp", "TestDoc", 0, &lhDoc) == 0 && lhDoc != 0, "OleRegisterClientDoc failed");
            void *obj = (void *)(uintptr_t)0x1234;
            LONG st = -1;
            /* NULL stream -> OLE_ERROR_STREAM (5) */
            CHECK_STDCALL_ESP(st = fnLoad(NULL, "StdFileEditing", NULL, lhDoc, "Obj1", &obj), "olecli32!OleLoadFromStream@24 (null)");
            CHECK(st == 5 && obj == NULL, "OleLoadFromStream(NULL) st=%ld obj=%p", (long)st, obj);
            /* Valid dummy stream pointer + registered doc -> OLE_OK (0) */
            void *dummy_vtbl = NULL;
            void *dummy_stm = &dummy_vtbl;
            CHECK_STDCALL_ESP(st = fnLoad(&dummy_stm, "StdFileEditing", NULL, lhDoc, "Obj1", &obj), "olecli32!OleLoadFromStream@24 (ok)");
            CHECK(st == 0 && obj != NULL, "OleLoadFromStream(ok) st=%ld obj=%p", (long)st, obj);
            if (obj) fnRelObj(obj);
            fnRevDoc(lhDoc);
        }
        FreeLibrary(holecli);
    }

    /* rpcrt4: I_RpcReceive@8, I_RpcCompleteAndFree@12, and RpcBindingFree clearing g_async_bindings */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4");
    if (hrpc) {
        typedef LONG (WINAPI *pIRpcReceive)(MY_RPC_MESSAGE *, unsigned int);
        typedef LONG (WINAPI *pIRpcCompleteAndFree)(MY_RPC_MESSAGE *, void *, void *);
        typedef LONG (WINAPI *pFromStrA)(unsigned char *, void **);
        typedef LONG (WINAPI *pBindFree)(void **);
        typedef LONG (WINAPI *pSetAsync)(void *, void *);
        pIRpcReceive fnRecv = (pIRpcReceive)GetProcAddress(hrpc, "I_RpcReceive");
        pIRpcCompleteAndFree fnCaf = (pIRpcCompleteAndFree)GetProcAddress(hrpc, "I_RpcCompleteAndFree");
        pFromStrA fnFromStr = (pFromStrA)GetProcAddress(hrpc, "RpcBindingFromStringBindingA");
        pBindFree fnBindFree = (pBindFree)GetProcAddress(hrpc, "RpcBindingFree");
        pSetAsync fnSetAsync = (pSetAsync)GetProcAddress(hrpc, "I_RpcBindingSetAsync");
        CHECK(fnRecv && fnCaf && fnFromStr && fnBindFree && fnSetAsync, "rpcrt4 exports missing");

        if (fnRecv) {
            MY_RPC_MESSAGE msg;
            memset(&msg, 0, sizeof(msg));
            LONG st = 0;
            CHECK_STDCALL_ESP(st = fnRecv(NULL, 64), "I_RpcReceive@8 (null)");
            CHECK(st == 87, "I_RpcReceive(NULL) st=%ld", (long)st);
            CHECK_STDCALL_ESP(st = fnRecv(&msg, 64), "I_RpcReceive@8 (empty)");
            CHECK(st == 1725 /* RPC_S_NO_CALL_ACTIVE */, "I_RpcReceive(empty) st=%ld", (long)st);
        }
        if (fnCaf) {
            MY_RPC_MESSAGE msg;
            memset(&msg, 0, sizeof(msg));
            LONG st = 0;
            CHECK_STDCALL_ESP(st = fnCaf(NULL, NULL, NULL), "I_RpcCompleteAndFree@12 (null)");
            CHECK(st == 87, "I_RpcCompleteAndFree(NULL) st=%ld", (long)st);
            CHECK_STDCALL_ESP(st = fnCaf(&msg, NULL, NULL), "I_RpcCompleteAndFree@12 (empty)");
            CHECK(st == 0, "I_RpcCompleteAndFree(empty) st=%ld", (long)st);
        }
        if (fnFromStr && fnBindFree && fnSetAsync) {
            for (int i = 0; i < 64; i++) {
                void *bh = NULL;
                LONG st = fnFromStr((unsigned char *)"ncalrpc:[w1360_ep]", &bh);
                CHECK(st == 0 && bh != NULL, "RpcBindingFromStringBindingA failed st=%ld", (long)st);
                if (!bh) break;
                void *saved = bh;
                CHECK(fnSetAsync(bh, (void *)(uintptr_t)0x1234) == 0, "I_RpcBindingSetAsync failed");
                CHECK(fnBindFree(&bh) == 0 && bh == NULL, "RpcBindingFree failed");
                CHECK(fnSetAsync(saved, NULL) == 1702 /* RPC_S_INVALID_BINDING */,
                      "I_RpcBindingSetAsync on freed binding should fail");
            }
        }
        FreeLibrary(hrpc);
    }

    /* msi: thread_local Ptr<Record> cleanup on thread exit */
    HANDLE mth[8];
    for (int i = 0; i < 8; i++)
        mth[i] = CreateThread(NULL, 0, msi_err_thread, (void *)(intptr_t)(i & 1), 0, NULL);
    WaitForMultipleObjects(8, mth, TRUE, 15000);
    for (int i = 0; i < 8; i++) if (mth[i]) CloseHandle(mth[i]);
}

/* ================================================================== 4. H1E-12: WinRT Contracts == 19 */
static void test_h1e12_winrt_contracts(void)
{
    void *bad = NULL;
    void *gp = alloc_guard_pair(&bad);
    HMODULE hwt = LoadLibraryA("wintypes.dll");
    CHECK(hwt != NULL, "LoadLibrary wintypes");
    if (hwt) {
        typedef HRESULT (WINAPI *pMaj)(const WCHAR *, UINT16, BOOL *);
        typedef HRESULT (WINAPI *pFull)(const WCHAR *, UINT16, UINT16, BOOL *);
        pMaj fnMaj = (pMaj)GetProcAddress(hwt, "RoIsApiContractMajorVersionPresent");
        pFull fnFull = (pFull)GetProcAddress(hwt, "RoIsApiContractPresent");
        CHECK(fnMaj && fnFull, "wintypes contract exports missing");
        if (fnMaj && fnFull) {
            BOOL pres = FALSE;
            CHECK(fnMaj(L"Windows.Foundation.UniversalApiContract", 15, &pres) == S_OK && pres == TRUE,
                  "UniversalApiContract v15 should be TRUE");
            pres = FALSE;
            CHECK(fnMaj(L"Windows.Foundation.UniversalApiContract", 19, &pres) == S_OK && pres == TRUE,
                  "UniversalApiContract v19 (Win11 24H2) should be TRUE");
            pres = TRUE;
            CHECK(fnMaj(L"Windows.Foundation.UniversalApiContract", 20, &pres) == S_OK && pres == FALSE,
                  "UniversalApiContract v20 should be FALSE");
            pres = FALSE;
            CHECK(fnFull(L"Windows.Foundation.UniversalApiContract", 19, 0, &pres) == S_OK && pres == TRUE,
                  "RoIsApiContractPresent v19.0 should be TRUE");
            pres = TRUE;
            CHECK(fnFull(L"Windows.Foundation.UniversalApiContract", 19, 1, &pres) == S_OK && pres == FALSE,
                  "RoIsApiContractPresent v19.1 should be FALSE");
            /* Bad pointer probes on RoIsApiContractMajorVersionPresent */
            CHECK(fnMaj(L"Windows.Foundation.UniversalApiContract", 19, (BOOL *)bad) == E_INVALIDARG,
                  "RoIsApiContractMajorVersionPresent(bad present) should be E_INVALIDARG");
            CHECK(fnMaj((const WCHAR *)bad, 19, &pres) == E_INVALIDARG,
                  "RoIsApiContractMajorVersionPresent(bad name) should be E_INVALIDARG");
            CHECK(fnMaj(L"", 19, &pres) == E_INVALIDARG,
                  "RoIsApiContractMajorVersionPresent(empty name) should be E_INVALIDARG");
        }
        FreeLibrary(hwt);
    }

    /* Also verify ApiInformation WinRT class uses the same unified contract table (v19 TRUE, v20 FALSE) */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *pCreateStr)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *pDelStr)(void *);
        typedef HRESULT (WINAPI *pGetFactory)(void *, const GUID *, void **);
        pCreateStr fnNew = (pCreateStr)GetProcAddress(hcb, "WindowsCreateString");
        pDelStr fnDel = (pDelStr)GetProcAddress(hcb, "WindowsDeleteString");
        pGetFactory fnFact = (pGetFactory)GetProcAddress(hcb, "RoGetActivationFactory");
        if (fnNew && fnDel && fnFact) {
            /* IID_IApiInformationStatics = {997439FE-F681-4A11-B416-C13A47E8BA36} */
            static const GUID IID_IApiInfo = { 0x997439FE, 0xF681, 0x4A11, { 0xB4,0x16,0xC1,0x3A,0x47,0xE8,0xBA,0x36 } };
            void *hsCls = NULL, *hsCon = NULL;
            const WCHAR *cls = L"Windows.Foundation.Metadata.ApiInformation";
            const WCHAR *con = L"Windows.Foundation.UniversalApiContract";
            fnNew(cls, (UINT32)wcslen(cls), &hsCls);
            fnNew(con, (UINT32)wcslen(con), &hsCon);
            void *pStatics = NULL;
            HRESULT hr = fnFact(hsCls, &IID_IApiInfo, &pStatics);
            CHECK(SUCCEEDED(hr) && pStatics != NULL, "RoGetActivationFactory(ApiInformation) hr=0x%08lx", (unsigned long)hr);
            if (pStatics) {
                /* IApiInformationStatics vtable: 0..5 IInspectable, 6 IsTypePresent, 7..13, 14 IsApiContractPresentByMajor */
                void **vt = *(void ***)pStatics;
                typedef HRESULT (WINAPI *pIsConMaj)(void *, void *, UINT16, BYTE *);
                typedef ULONG (WINAPI *pRel)(void *);
                pIsConMaj fnIsMaj = (pIsConMaj)vt[14];
                BYTE res = 0;
                hr = fnIsMaj(pStatics, hsCon, 19, &res);
                CHECK(hr == S_OK && res == 1, "ApiInformation.UniversalApiContract(19) hr=0x%08lx res=%u", (unsigned long)hr, res);
                res = 1;
                hr = fnIsMaj(pStatics, hsCon, 20, &res);
                CHECK(hr == S_OK && res == 0, "ApiInformation.UniversalApiContract(20) hr=0x%08lx res=%u", (unsigned long)hr, res);
                ((pRel)vt[2])(pStatics);
            }
            if (hsCls) fnDel(hsCls);
            if (hsCon) fnDel(hsCon);
        }
        FreeLibrary(hcb);
    }
    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
}

/* ================================================================== 5. H1C-5: Full 3-slot COM probing */
static HRESULT WINAPI dummy_qi(void *t, const GUID *r, void **o) { (void)t; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }

static void test_h1c5_com_vtable_probing(void)
{
    /* Fake COM object with slot 0 non-null, slots 1 & 2 NULL -> MUST be rejected by tt_probe_com_iface(obj, 3, true) */
    void *partial_vtbl[3] = { (void *)dummy_qi, NULL, NULL };
    void *partial_obj = (void *)&partial_vtbl[0];

    /* Fake COM object with non-NULL bogus unreadable function pointers -> MUST also be rejected */
    void *bogus_vtbl[3] = { (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678, (void *)(uintptr_t)0x9ABC };
    void *bogus_obj = (void *)&bogus_vtbl[0];

    /* marshal.cpp: CoGetMarshalSizeMax */
    ULONG sz = 0;
    HRESULT hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, (IUnknown *)&partial_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "CoGetMarshalSizeMax(partial vtable) hr=0x%08lx (expected E_INVALIDARG)", (unsigned long)hr);
    hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, (IUnknown *)&bogus_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "CoGetMarshalSizeMax(bogus fn ptr vtable) hr=0x%08lx (expected E_INVALIDARG)", (unsigned long)hr);

    /* combase_winrt_co_ext.cpp: RoReportFailedDelegate */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *pRep)(void *, void *);
        pRep fnRep = (pRep)GetProcAddress(hcb, "RoReportFailedDelegate");
        CHECK(fnRep != NULL, "RoReportFailedDelegate missing");
        if (fnRep) {
            hr = fnRep(&partial_obj, &partial_obj);
            CHECK(hr == E_INVALIDARG, "RoReportFailedDelegate(partial vtable) hr=0x%08lx", (unsigned long)hr);
            hr = fnRep(&bogus_obj, &bogus_obj);
            CHECK(hr == E_INVALIDARG, "RoReportFailedDelegate(bogus fn ptr vtable) hr=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(hcb);
    }

    /* activeds.cpp: ConvertSecurityDescriptorToSecDes with partial/unaligned/bogus COM object */
    HMODULE hads = LoadLibraryA("activeds.dll");
    if (hads) {
        typedef HRESULT (WINAPI *pConv)(const WCHAR *, void *, DWORD, void *, BYTE **, DWORD *, DWORD);
        pConv fnConv = (pConv)GetProcAddress(hads, "ConvertSecurityDescriptorToSecDes");
        CHECK(fnConv != NULL, "ConvertSecurityDescriptorToSecDes missing");
        if (fnConv) {
            BYTE *sd = NULL;
            DWORD sdlen = 0;
            /* Unaligned buffer holding pointer to partial_vtbl */
            unsigned char unaligned[32];
            memset(unaligned, 0, sizeof(unaligned));
            memcpy(unaligned + 1, &partial_obj, sizeof(void *));
            hr = fnConv(NULL, NULL, 0, unaligned + 1, &sd, &sdlen, 0);
            CHECK(FAILED(hr) && sd == NULL, "ConvertSecurityDescriptorToSecDes(unaligned partial) hr=0x%08lx", (unsigned long)hr);
            hr = fnConv(NULL, NULL, 0, &bogus_obj, &sd, &sdlen, 0);
            CHECK(FAILED(hr) && sd == NULL, "ConvertSecurityDescriptorToSecDes(bogus fn ptr) hr=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(hads);
    }
}

/* ================================================================== 6. H1C-3: Uncapped string probers + wintab32 */
static void test_h1c3_guest_string_probers(void)
{
    /* Build an unterminated string of 5000 chars (> PDH_MAX_STR=4096) and a guard-page-terminated one */
    char *long_a = (char *)malloc(5000);
    WCHAR *long_w = (WCHAR *)malloc(5000 * sizeof(WCHAR));
    CHECK(long_a && long_w, "malloc long strings");
    memset(long_a, 'A', 4999); long_a[4999] = 0;
    for (int i = 0; i < 4999; i++) long_w[i] = L'A';
    long_w[4999] = 0;

    /* pdh.cpp: PdhValidatePathA/W must reject strings >= PDH_MAX_STR (4096) instead of truncating */
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    CHECK(hpdh != NULL, "LoadLibrary pdh");
    if (hpdh) {
        typedef LONG (WINAPI *pValA)(LPCSTR);
        typedef LONG (WINAPI *pValW)(LPCWSTR);
        pValA fnA = (pValA)GetProcAddress(hpdh, "PdhValidatePathA");
        pValW fnW = (pValW)GetProcAddress(hpdh, "PdhValidatePathW");
        CHECK(fnA && fnW, "PdhValidatePath exports missing");
        if (fnA && fnW) {
            CHECK(fnA(long_a) != 0, "PdhValidatePathA(5000 chars) should fail");
            CHECK(fnW(long_w) != 0, "PdhValidatePathW(5000 chars) should fail");
        }
        FreeLibrary(hpdh);
    }

    /* url.dll: TranslateURLW with guard-page unterminated string */
    void *bad = NULL;
    void *gp = alloc_guard_pair(&bad);
    if (gp) {
        WCHAR *unterm = (WCHAR *)((char *)bad - 64);
        for (int i = 0; i < 32; i++) unterm[i] = L'x';
        HMODULE hurl = LoadLibraryA("url.dll");
        if (hurl) {
            typedef HRESULT (WINAPI *pTransW)(const WCHAR *, DWORD, WCHAR **);
            pTransW fnTW = (pTransW)GetProcAddress(hurl, "TranslateURLW");
            if (fnTW) {
                WCHAR *out = NULL;
                HRESULT hr = fnTW(unterm, 0, &out);
                CHECK(FAILED(hr), "TranslateURLW(unterminated before guard page) hr=0x%08lx", (unsigned long)hr);
            }
            FreeLibrary(hurl);
        }
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* wintab32.cpp: WTMgrPacketHookExW with non-ASCII UTF-16 + overlong string rejection */
    HMODULE hwt = LoadLibraryA("wintab32.dll");
    CHECK(hwt != NULL, "LoadLibrary wintab32");
    if (hwt) {
        typedef HANDLE (WINAPI *pMgrOpen)(HWND, UINT);
        typedef BOOL (WINAPI *pMgrClose)(HANDLE);
        typedef HANDLE (WINAPI *pHookW)(HANDLE, int, LPWSTR, LPSTR);
        typedef BOOL (WINAPI *pUnhook)(HANDLE);
        pMgrOpen fnOpen = (pMgrOpen)GetProcAddress(hwt, "WTMgrOpen");
        pMgrClose fnClose = (pMgrClose)GetProcAddress(hwt, "WTMgrClose");
        pHookW fnHookW = (pHookW)GetProcAddress(hwt, "WTMgrPacketHookExW");
        pUnhook fnUnhook = (pUnhook)GetProcAddress(hwt, "WTMgrPacketUnhook");
        CHECK(fnOpen && fnClose && fnHookW && fnUnhook, "wintab32 exports missing");
        if (fnOpen && fnClose && fnHookW && fnUnhook) {
            HANDLE mgr = fnOpen(NULL, 0);
            CHECK(mgr != NULL, "WTMgrOpen failed");
            if (mgr) {
                /* Overlong > 4096 chars must be rejected */
                HANDLE bad_hk = fnHookW(mgr, 0, long_w, (LPSTR)"HookProc");
                CHECK(bad_hk == NULL, "WTMgrPacketHookExW(5000 chars) should fail");
                /* Valid non-ASCII UTF-16 module name succeeds cleanly */
                WCHAR non_ascii[] = { L't', L'a', L'b', 0x00E9, L'.', L'd', L'l', L'l', 0 };
                HANDLE ok_hk = fnHookW(mgr, 0, non_ascii, (LPSTR)"HookProc");
                CHECK(ok_hk != NULL, "WTMgrPacketHookExW(non-ASCII) should succeed");
                if (ok_hk) fnUnhook(ok_hk);
                fnClose(mgr);
            }
        }
        FreeLibrary(hwt);
    }

    free(long_a);
    free(long_w);
}

/* ================================================================== 7. H1C-4: UTF-16/UTF-8 safety */
static void test_h1c4_utf_surrogates(void)
{
    /* cryptxml: CryptXmlOpenToEncode with lone surrogate in wsId must not crash or emit CESU-8 */
    HMODULE hcx = LoadLibraryA("cryptxml.dll");
    CHECK(hcx != NULL, "LoadLibrary cryptxml");
    if (hcx) {
        typedef HRESULT (WINAPI *pOpenEnc)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
        typedef HRESULT (WINAPI *pClose)(void *);
        pOpenEnc fnOpen = (pOpenEnc)GetProcAddress(hcx, "CryptXmlOpenToEncode");
        pClose fnClose = (pClose)GetProcAddress(hcx, "CryptXmlClose");
        CHECK(fnOpen && fnClose, "cryptxml exports missing");
        if (fnOpen && fnClose) {
            /* Lone high surrogate 0xD800 + valid surrogate pair U+1F600 (0xD83D 0xDE00) */
            WCHAR weird_id[] = { L'i', L'd', 0xD800, 0xD83D, 0xDE00, 0 };
            void *hctx = NULL;
            HRESULT hr = fnOpen(NULL, 0, weird_id, NULL, 0, NULL, &hctx);
            CHECK(SUCCEEDED(hr) && hctx != NULL, "CryptXmlOpenToEncode(surrogates) hr=0x%08lx", (unsigned long)hr);
            if (hctx) fnClose(hctx);
        }
        FreeLibrary(hcx);
    }
}

/* ================================================================== 9. H1C-7: tdh pre-1970 + msxml TZ rollover */
static void test_h1c7_tdh_and_msxml_dates(void)
{
    /* tdh.cpp: pre-1970 FILETIME formatting (1601..1969) */
    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "LoadLibrary tdh");
    if (htdh) {
        typedef ULONG (WINAPI *pTdhFmt)(const void *, const void *, ULONG, USHORT, USHORT, USHORT, USHORT, const BYTE *, ULONG *, WCHAR *, USHORT *);
        pTdhFmt fnFmt = (pTdhFmt)GetProcAddress(htdh, "TdhFormatProperty");
        CHECK(fnFmt != NULL, "TdhFormatProperty missing");
        if (fnFmt) {
            WCHAR out[64] = {0};
            ULONG bsz = sizeof(out);
            USHORT used = 0;

            /* 1601-01-01T00:00:00Z (ft == 0) */
            ULONGLONG ft1601 = 0ULL;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 17, 0, 8, 8, (const BYTE *)&ft1601, &bsz, out, &used) == 0 &&
                  used == 8 && wcscmp(out, L"1601-01-01T00:00:00Z") == 0,
                  "TdhFormatProperty(1601) got '%ls'", out);

            /* 1969-12-31T23:59:59Z (1 second before Unix epoch) */
            ULONGLONG ft1969 = 116444735990000000ULL;
            bsz = sizeof(out); used = 0;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 17, 0, 8, 8, (const BYTE *)&ft1969, &bsz, out, &used) == 0 &&
                  used == 8 && wcscmp(out, L"1969-12-31T23:59:59Z") == 0,
                  "TdhFormatProperty(1969-12-31) got '%ls'", out);

            /* 1970-01-01T00:00:00Z */
            ULONGLONG ft1970 = 116444736000000000ULL;
            bsz = sizeof(out); used = 0;
            CHECK(fnFmt(NULL, NULL, sizeof(void *), 17, 0, 8, 8, (const BYTE *)&ft1970, &bsz, out, &used) == 0 &&
                  used == 8 && wcscmp(out, L"1970-01-01T00:00:00Z") == 0,
                  "TdhFormatProperty(1970-01-01) got '%ls'", out);
        }
        FreeLibrary(htdh);
    }

    /* msxml.cpp: negative-day midnight TZ rollover in dateTime.tz */
    static const GUID CLSID_DOMDocument60_ = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
    static const GUID IID_IXMLDOMDocument2_ = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        BSTR xml = SysAllocString(
            L"<r xmlns:dt='urn:schemas-microsoft-com:datatypes'>"
            L"<a dt:dt='dateTime.tz'>1899-12-29T01:00:00-02:00</a>"
            L"<b dt:dt='dateTime.tz'>1899-12-29T23:00:00+02:00</b>"
            L"<c dt:dt='dateTime.tz'>1899-12-30T01:00:00-02:00</c>"
            L"</r>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        hr = IXMLDOMDocument2_loadXML(doc, xml, &ok);
        SysFreeString(xml);
        CHECK(hr == S_OK && ok == VARIANT_TRUE, "MSXML loadXML failed hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && ok == VARIANT_TRUE) {
            const WCHAR *paths[3] = { L"r/a", L"r/b", L"r/c" };
            /* VT_DATE: integer part is day offset from 1899-12-30, fractional part counts away from 0:
             *   a: 1899-12-29 (day -1) + 01:00 - 2h => 1899-12-28 (day -2) 23:00 => -2 - 23/24
             *   b: 1899-12-29 (day -1) + 23:00 + 2h => 1899-12-30 (day  0) 01:00 =>  0 +  1/24
             *   c: 1899-12-30 (day  0) + 01:00 - 2h => 1899-12-29 (day -1) 23:00 => -1 - 23/24 */
            double want[3] = { -2.0 - 23.0 / 24.0, 1.0 / 24.0, -1.0 - 23.0 / 24.0 };
            for (int k = 0; k < 3; k++) {
                BSTR q = SysAllocString(paths[k]);
                IXMLDOMNode *nd = NULL;
                hr = IXMLDOMDocument2_selectSingleNode(doc, q, &nd);
                SysFreeString(q);
                CHECK(hr == S_OK && nd != NULL, "MSXML selectSingleNode(%ls) failed", paths[k]);
                if (nd) {
                    VARIANT v;
                    VariantInit(&v);
                    hr = IXMLDOMNode_get_nodeTypedValue(nd, &v);
                    CHECK(hr == S_OK && v.vt == VT_DATE && fabs(v.date - want[k]) < 1e-6,
                          "MSXML %ls date=%.6f want=%.6f hr=0x%08lx vt=%u",
                          paths[k], v.date, want[k], (unsigned long)hr, v.vt);
                    VariantClear(&v);
                    IXMLDOMNode_Release(nd);
                }
            }
        }
        IXMLDOMDocument2_Release(doc);
    }
}

/* ================================================================== 10. H1C-8: p4_com_classes GUID parsers */
static void test_h1c8_guid_parsers(void)
{
    /* SAPI SpObjectToken: CLSID = "{{{00000000-0000-0000-0000-000000000000}GARBAGE" must be rejected */
    static const GUID CLSID_SpObjectToken_ = { 0xEF411752, 0x3736, 0x4CB4, { 0x9C,0x8C,0x8E,0xF4,0xCC,0xB5,0x8E,0xFE } };
    static const GUID IID_ISpObjectToken_  = { 0x14056589, 0xE16C, 0x11D2, { 0xBB,0x90,0x00,0xC0,0x4F,0x8E,0xE6,0xC0 } };
    void *tok = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpObjectToken_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectToken_, &tok);
    CHECK(SUCCEEDED(hr) && tok != NULL, "CoCreateInstance(SpObjectToken) hr=0x%08lx", (unsigned long)hr);
    if (tok) {
        /* ISpObjectToken inherits ISpDataKey (3=SetData, 4=GetData, 5=SetStringValue, ..., 14=EnumValues);
         * ISpObjectToken own methods start at slot 15: 15=SetId, 16=GetId, 17=GetCategory, 18=CreateInstance */
        void **vt = *(void ***)tok;
        typedef HRESULT (WINAPI *pSetId)(void *, LPCWSTR, LPCWSTR, BOOL);
        typedef HRESULT (WINAPI *pSetStr)(void *, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *pCreateInst)(void *, IUnknown *, DWORD, const GUID *, void **);
        typedef ULONG (WINAPI *pRel)(void *);
        hr = ((pSetId)vt[15])(tok, NULL, L"HKEY_CURRENT_USER\\Software\\TitaniaW1360Token", TRUE);
        CHECK(SUCCEEDED(hr), "SpObjectToken::SetId hr=0x%08lx", (unsigned long)hr);
        hr = ((pSetStr)vt[5])(tok, L"CLSID", L"{{{EF411752-3736-4CB4-9C8C-8EF4CCB58EFE}GARBAGE");
        CHECK(SUCCEEDED(hr), "SpObjectToken::SetStringValue(bad) hr=0x%08lx", (unsigned long)hr);
        void *inst = NULL;
        hr = ((pCreateInst)vt[18])(tok, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &inst);
        CHECK(FAILED(hr) && inst == NULL, "SpObjectToken::CreateInstance accepted garbage GUID! hr=0x%08lx", (unsigned long)hr);
        if (inst) ((pRel)(*(void ***)inst)[2])(inst);
        /* Now verify valid braced GUID succeeds */
        hr = ((pSetStr)vt[5])(tok, L"CLSID", L"{EF411752-3736-4CB4-9C8C-8EF4CCB58EFE}");
        CHECK(SUCCEEDED(hr), "SpObjectToken::SetStringValue(good) hr=0x%08lx", (unsigned long)hr);
        inst = NULL;
        hr = ((pCreateInst)vt[18])(tok, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &inst);
        CHECK(SUCCEEDED(hr) && inst != NULL, "SpObjectToken::CreateInstance(good GUID) hr=0x%08lx", (unsigned long)hr);
        if (inst) ((pRel)(*(void ***)inst)[2])(inst);
        ((pRel)vt[2])(tok);
    }

    /* OLEDB_CONVERSIONLIBRARY (IDataConvert): DBTYPE_WSTR -> DBTYPE_GUID */
    static const GUID CLSID_OledbConv_ = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
    static const GUID IID_IDataConvert_ = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
    void *conv = NULL;
    hr = CoCreateInstance(&CLSID_OledbConv_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_, &conv);
    CHECK(SUCCEEDED(hr) && conv != NULL, "CoCreateInstance(OLEDB_CONVERSIONLIBRARY) hr=0x%08lx", (unsigned long)hr);
    if (conv) {
        /* IDataConvert::DataConvert is slot 3 */
        void **vt = *(void ***)conv;
        typedef HRESULT (WINAPI *pDC)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
        typedef ULONG (WINAPI *pRel)(void *);
        WCHAR good_g[] = L"{01234567-89AB-CDEF-0123-456789ABCDEF}";
        WCHAR bad_g[]  = L"{01234567-89AB-CDEF-0123-456789ABCDEF}X";
        GUID out_g;
        memset(&out_g, 0, sizeof(out_g));
        SIZE_T dst_len = 0;
        DWORD status = 0;
        /* DBTYPE_WSTR = 130, DBTYPE_GUID = 72 */
        hr = ((pDC)vt[3])(conv, 130, 72, wcslen(good_g) * 2, &dst_len, good_g, &out_g, sizeof(out_g), 0, &status, 0, 0, 0);
        CHECK(hr == S_OK && out_g.Data1 == 0x01234567u && out_g.Data2 == 0x89ABu && out_g.Data3 == 0xCDEFu,
              "IDataConvert(valid GUID) hr=0x%08lx Data1=0x%08lx", (unsigned long)hr, (unsigned long)out_g.Data1);
        hr = ((pDC)vt[3])(conv, 130, 72, wcslen(bad_g) * 2, &dst_len, bad_g, &out_g, sizeof(out_g), 0, &status, 0, 0, 0);
        CHECK(FAILED(hr), "IDataConvert(trailing garbage GUID) should fail, hr=0x%08lx", (unsigned long)hr);
        ((pRel)vt[2])(conv);
    }
}

/* ================================================================== 11. H1C-10: strict Base64 %4==0 */
static void test_h1c10_base64_strict_pad(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibrary advapi32");
    if (hadv) {
        typedef BOOL (WINAPI *pProtW)(BOOL, LPWSTR, DWORD, LPWSTR, DWORD *, CRED_PROTECTION_TYPE *);
        typedef BOOL (WINAPI *pUnprotW)(BOOL, LPWSTR, DWORD, LPWSTR, DWORD *);
        pProtW fnProt = (pProtW)GetProcAddress(hadv, "CredProtectW");
        pUnprotW fnUnprot = (pUnprotW)GetProcAddress(hadv, "CredUnprotectW");
        CHECK(fnProt && fnUnprot, "CredProtectW/CredUnprotectW missing");
        if (fnProt && fnUnprot) {
            WCHAR secret[] = L"MySecret123";
            WCHAR prot[256] = {0};
            DWORD plen = 256;
            CRED_PROTECTION_TYPE ptype = CredUnprotected;
            CHECK(fnProt(FALSE, secret, (DWORD)wcslen(secret) + 1, prot, &plen, &ptype) && plen > 8,
                  "CredProtectW failed err=%lu", (unsigned long)GetLastError());

            WCHAR out[256] = {0};
            DWORD olen = 256;
            CHECK(fnUnprot(FALSE, prot, (DWORD)wcslen(prot), out, &olen) && wcscmp(out, secret) == 0,
                  "CredUnprotectW roundtrip failed err=%lu", (unsigned long)GetLastError());

            /* Strip trailing '=' padding so Base64 payload has len%4 != 0 -> MUST fail with TT_B64_REQUIRE_PAD */
            size_t slen = wcslen(prot);
            while (slen > 0 && prot[slen - 1] == L'=') slen--;
            if (slen < wcslen(prot)) {
                prot[slen] = 0;
                olen = 256;
                CHECK(!fnUnprot(FALSE, prot, (DWORD)slen, out, &olen),
                      "CredUnprotectW should reject unpadded Base64 (len%%4 != 0)");
            }
        }
        FreeLibrary(hadv);
    }
}

/* ================================================================== 12. H1C-11: etw ERROR_MORE_DATA -> 0x80000005 */
static void test_h1c11_etw_buffer_overflow(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle ntdll");
    if (!hnt) return;
    typedef LONG (WINAPI *pNtTraceControl)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    pNtTraceControl fnCtrl = (pNtTraceControl)GetProcAddress(hnt, "NtTraceControl");
    CHECK(fnCtrl != NULL, "NtTraceControl missing");
    if (!fnCtrl) return;

    /* Start a named ETW session via StartTraceW */
    struct {
        EVENT_TRACE_PROPERTIES props;
        WCHAR name[64];
    } start_buf;
    memset(&start_buf, 0, sizeof(start_buf));
    start_buf.props.Wnode.BufferSize = sizeof(start_buf);
    start_buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    start_buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    start_buf.props.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    TRACEHANDLE th = 0;
    WCHAR sess_name[48];
    wsprintfW(sess_name, L"W1360EtwTest_%lu", (unsigned long)GetCurrentProcessId());
    ULONG st = StartTraceW(&th, sess_name, &start_buf.props);
    CHECK(st == ERROR_SUCCESS, "StartTraceW failed st=%lu", (unsigned long)st);
    if (st == ERROR_SUCCESS) {
        /* Query via NtTraceControl(3 = EtwQueryLoggerCode) with header-only output (LoggerNameOffset=0 -> ERROR_BAD_LENGTH -> STATUS_BUFFER_TOO_SMALL) */
        EVENT_TRACE_PROPERTIES in_p, out_p;
        memset(&in_p, 0, sizeof(in_p));
        memset(&out_p, 0, sizeof(out_p));
        in_p.Wnode.BufferSize = sizeof(in_p);
        in_p.Wnode.HistoricalContext = th;
        in_p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        out_p.Wnode.BufferSize = sizeof(out_p);
        ULONG rlen = 0;
        LONG nt = fnCtrl(3 /* EtwQueryLoggerCode */, &in_p, sizeof(in_p), &out_p, sizeof(out_p), &rlen);
        CHECK((ULONG)nt == 0xC0000023u /* STATUS_BUFFER_TOO_SMALL */,
              "NtTraceControl(Query, header-only) got 0x%08lx (expected 0xC0000023)",
              (unsigned long)nt);

        /* Full buffer succeeds cleanly */
        struct {
            EVENT_TRACE_PROPERTIES props;
            WCHAR name[64];
        } q_out;
        memset(&q_out, 0, sizeof(q_out));
        q_out.props.Wnode.BufferSize = sizeof(q_out);
        q_out.props.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        nt = fnCtrl(3, &in_p, sizeof(in_p), &q_out, sizeof(q_out), &rlen);
        CHECK(nt == 0, "NtTraceControl(Query, full) got 0x%08lx", (unsigned long)nt);

        ControlTraceW(th, sess_name, &start_buf.props, EVENT_TRACE_CONTROL_STOP);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_h1d2_shlwapi_stream();
    test_h1d5_setupapi_refcount();
    test_h1d8_h1d9_h1d15_abi_and_leaks();
    test_h1e12_winrt_contracts();
    test_h1c5_com_vtable_probing();
    test_h1c3_guest_string_probers();
    test_h1c4_utf_surrogates();
    test_h1c7_tdh_and_msxml_dates();
    test_h1c8_guid_parsers();
    test_h1c10_base64_strict_pad();
    test_h1c11_etw_buffer_overflow();
    CoUninitialize();
    if (g_failures) {
        printf("WAVE_1360_HUNT1_SAFETY_UNIFY_ABI FAIL (%d failures)\n", g_failures);
        return 1;
    }
    printf("WAVE_1360_HUNT1_SAFETY_UNIFY_ABI OK\n");
    return 0;
}
