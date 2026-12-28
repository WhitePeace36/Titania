/*
 * test_h28_core_nt_fs_io_1440.c — Bug Hunt 28 Core NT, File I/O, Pipes, IOCP, Console,
 * Registry, Process/Sync & KernelBase regression tests (H28-CORE-01 through H28-CORE-08).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS          ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_VIOLATION ((NTSTATUS_)0xC0000005L)
#define ST_BUFFER_OVERFLOW  ((NTSTATUS_)0x80000005L)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName;
    ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

static void init_us(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)(uintptr_t)s;
}
static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static DWORD get_handle_count(void)
{
    DWORD cnt = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &cnt), "GetProcessHandleCount err=%lu", GetLastError());
    return cnt;
}

/* Shared page-flipper helper to reliably hit the probe->writeback TOCTOU window */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG started;
} FlipCtx;

static DWORD WINAPI page_flipper_thread(void *arg)
{
    FlipCtx *ctx = (FlipCtx *)arg;
    InterlockedExchange(&ctx->started, 1);
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *ctx, void *page)
{
    ctx->page = page;
    ctx->stop = 0;
    ctx->started = 0;
    HANDLE t = CreateThread(NULL, 0, page_flipper_thread, ctx, 0, NULL);
    while (t && !InterlockedCompareExchange(&ctx->started, 0, 0)) SwitchToThread();
    return t;
}

static void stop_flipper(FlipCtx *ctx, HANDLE t)
{
    InterlockedExchange(&ctx->stop, 1);
    if (t) {
        WaitForSingleObject(t, 5000);
        CloseHandle(t);
    }
    DWORD oldp = 0;
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
}

/* ============================================================================
 * H28-CORE-01: GetSystemFileCacheSize bad/racing output ptrs must not deadlock
 * ============================================================================ */
static void test_h28_core_01_file_cache(HMODULE kb)
{
    typedef BOOL (WINAPI *gsfc_fn)(SIZE_T *, SIZE_T *, DWORD *);
    typedef BOOL (WINAPI *ssfc_fn)(SIZE_T, SIZE_T, DWORD);
    gsfc_fn pGSFC = (gsfc_fn)(void *)GetProcAddress(kb, "GetSystemFileCacheSize");
    ssfc_fn pSSFC = (ssfc_fn)(void *)GetProcAddress(kb, "SetSystemFileCacheSize");
    CHECK(pGSFC && pSSFC, "Get/SetSystemFileCacheSize missing");
    if (!pGSFC || !pSSFC) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && na && rw, "VirtualAlloc cache pages");

    SIZE_T mn = 0, mx = 0; DWORD fl = 0;
    CHECK(!pGSFC((SIZE_T *)ro, &mx, &fl), "GetSystemFileCacheSize RO min_size must fail");
    CHECK(!pGSFC(&mn, (SIZE_T *)na, &fl), "GetSystemFileCacheSize NOACCESS max_size must fail");
    CHECK(!pGSFC(&mn, &mx, (DWORD *)ro), "GetSystemFileCacheSize RO flags must fail");
    CHECK(!pGSFC(NULL, &mx, &fl), "GetSystemFileCacheSize NULL min_size must fail");

    /* Race VirtualProtect RW <-> RO against GetSystemFileCacheSize: must never deadlock g_cache_lock */
    FlipCtx fctx;
    HANDLE ft = start_flipper(&fctx, rw);
    SIZE_T *rmin = (SIZE_T *)rw;
    SIZE_T *rmax = (SIZE_T *)((BYTE *)rw + 16);
    DWORD  *rfl  = (DWORD *)((BYTE *)rw + 32);
    int ok_cnt = 0, fail_cnt = 0;
    for (int i = 0; i < 400; i++) {
        if (pGSFC(rmin, rmax, rfl)) ok_cnt++;
        else {
            DWORD e = GetLastError();
            CHECK(e == ERROR_INVALID_PARAMETER || e == ERROR_NOACCESS,
                  "unexpected GetSystemFileCacheSize err=%lu", (unsigned long)e);
            fail_cnt++;
        }
    }
    stop_flipper(&fctx, ft);
    CHECK(ok_cnt + fail_cnt == 400, "all GetSystemFileCacheSize iterations completed");

    /* Verify g_cache_lock is NOT deadlocked after faults */
    CHECK(pSSFC(2 * 1024 * 1024, 32 * 1024 * 1024, 1 | 4), "SetSystemFileCacheSize after faults");
    CHECK(pGSFC(&mn, &mx, &fl) && mn == 2 * 1024 * 1024 && mx == 32 * 1024 * 1024 && fl == 5,
          "GetSystemFileCacheSize after faults mn=%Iu mx=%Iu fl=%lu", mn, mx, (unsigned long)fl);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
}

/* ============================================================================
 * H28-CORE-02: SubmitIoRing on IOCP-bound overlapped handle posts 0 IOCP packets
 * ============================================================================ */
typedef struct { DWORD Required, Advisory; } IOR_FLAGS_;
typedef struct { DWORD Kind; union { HANDLE Handle; UINT32 Index; } Handle; } IOR_HREF_;
typedef struct { DWORD Kind; union { void *Address; struct { UINT32 Index; UINT32 Offset; } IndexAndOffset; } Buffer; } IOR_BREF_;
typedef struct { UINT_PTR UserData; HRESULT ResultCode; ULONG_PTR Information; } IOR_CQE_;

static DWORD WINAPI pipe_delayed_writer(void *p)
{
    HANDLE h = *(HANDLE *)p;
    Sleep(40);
    const char msg[] = "PENDING_PIPE_OK";
    DWORD nw = 0;
    OVERLAPPED wov; memset(&wov, 0, sizeof wov);
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!WriteFile(h, msg, (DWORD)sizeof(msg), &nw, &wov) &&
        GetLastError() == ERROR_IO_PENDING)
        GetOverlappedResult(h, &wov, &nw, TRUE);
    if (wov.hEvent) CloseHandle(wov.hEvent);
    return 0;
}

static void test_h28_core_02_ioring_iocp(HMODULE kb)
{
    typedef HRESULT (WINAPI *pCr_t)(DWORD, IOR_FLAGS_, UINT32, UINT32, HANDLE *);
    typedef HRESULT (WINAPI *pCl_t)(HANDLE);
    typedef HRESULT (WINAPI *pRd_t)(HANDLE, IOR_HREF_, IOR_BREF_, UINT32, UINT64, UINT_PTR, DWORD);
    typedef HRESULT (WINAPI *pWr_t)(HANDLE, IOR_HREF_, IOR_BREF_, UINT32, UINT64, UINT_PTR, DWORD, DWORD);
    typedef HRESULT (WINAPI *pSub_t)(HANDLE, UINT32, UINT32, UINT32 *);
    typedef HRESULT (WINAPI *pPop_t)(HANDLE, IOR_CQE_ *);

    pCr_t  pCr  = (pCr_t)(void *)GetProcAddress(kb, "CreateIoRing");
    pCl_t  pCl  = (pCl_t)(void *)GetProcAddress(kb, "CloseIoRing");
    pRd_t  pRd  = (pRd_t)(void *)GetProcAddress(kb, "BuildIoRingReadFile");
    pWr_t  pWr  = (pWr_t)(void *)GetProcAddress(kb, "BuildIoRingWriteFile");
    pSub_t pSub = (pSub_t)(void *)GetProcAddress(kb, "SubmitIoRing");
    pPop_t pPop = (pPop_t)(void *)GetProcAddress(kb, "PopIoRingCompletion");
    CHECK(pCr && pCl && pRd && pSub && pPop, "IoRing exports missing");
    if (!pCr || !pCl || !pRd || !pSub || !pPop) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h28", 0, tfile);

    HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW overlapped failed err=%lu", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) { DeleteFileW(tfile); return; }

    HANDLE iocp = CreateIoCompletionPort(hf, NULL, (ULONG_PTR)0x2802u, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed err=%lu", GetLastError());

    HANDLE ring = NULL;
    CHECK(pCr(300u, (IOR_FLAGS_){ 0, 0 }, 16, 32, &ring) == S_OK && ring != NULL, "CreateIoRing failed");
    if (ring && iocp) {
        char wdata[32] = "H28_IORING_NO_IOCP_PACKET_TEST!";
        char rdata[32];
        memset(rdata, 0, sizeof rdata);

        IOR_HREF_ href; memset(&href, 0, sizeof href); href.Kind = 0; href.Handle.Handle = hf;
        IOR_BREF_ wbref; memset(&wbref, 0, sizeof wbref); wbref.Kind = 0; wbref.Buffer.Address = wdata;
        IOR_BREF_ rbref; memset(&rbref, 0, sizeof rbref); rbref.Kind = 0; rbref.Buffer.Address = rdata;

        if (pWr) {
            CHECK(pWr(ring, href, wbref, (UINT32)sizeof(wdata), 0, (UINT_PTR)0x111u, 0, 0) == S_OK, "BuildIoRingWriteFile");
            UINT32 sub = 0;
            CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1, "SubmitIoRing write");
            IOR_CQE_ cqe; memset(&cqe, 0, sizeof cqe);
            CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK && cqe.Information == sizeof(wdata), "PopIoRing write");
        } else {
            OVERLAPPED ov; memset(&ov, 0, sizeof ov);
            ov.hEvent = (HANDLE)(uintptr_t)1;
            DWORD nw = 0;
            BOOL ok = WriteFile(hf, wdata, (DWORD)sizeof(wdata), &nw, &ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(hf, &ov, &nw, TRUE);
            CHECK(ok && nw == sizeof(wdata), "seed WriteFile");
        }

        CHECK(pRd(ring, href, rbref, (UINT32)sizeof(rdata), 0, (UINT_PTR)0x222u, 0) == S_OK, "BuildIoRingReadFile");
        UINT32 sub = 0;
        CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1, "SubmitIoRing read");
        IOR_CQE_ cqe; memset(&cqe, 0, sizeof cqe);
        CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK &&
              cqe.UserData == (UINT_PTR)0x222u && cqe.Information == sizeof(rdata) &&
              memcmp(rdata, wdata, sizeof(wdata)) == 0, "PopIoRing read data mismatch");

        /* CRITICAL: IOCP must have received ZERO packets from SubmitIoRing! */
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = (LPOVERLAPPED)(uintptr_t)0xBAD;
        BOOL got = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 0);
        CHECK(!got && pov == NULL && GetLastError() == WAIT_TIMEOUT,
              "spurious IOCP packet after SubmitIoRing! got=%d pov=%p err=%lu",
              (int)got, (void *)pov, (unsigned long)GetLastError());

        /* Sanity check: a real overlapped ReadFile with hEvent=NULL DOES post to IOCP */
        OVERLAPPED real_ov; memset(&real_ov, 0, sizeof real_ov);
        char r2[32]; memset(r2, 0, sizeof r2);
        DWORD nr = 0;
        BOOL rok = ReadFile(hf, r2, (DWORD)sizeof(r2), &nr, &real_ov);
        CHECK(rok || GetLastError() == ERROR_IO_PENDING, "real ReadFile failed err=%lu", GetLastError());
        got = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 2000);
        CHECK(got && key == (ULONG_PTR)0x2802u && pov == &real_ov && bytes == sizeof(r2),
              "real IOCP packet mismatch got=%d key=%Ix pov=%p bytes=%lu",
              (int)got, (size_t)key, (void *)pov, (unsigned long)bytes);

        /* Pending async raw-HANDLE IoRing op (overlapped named pipe bound to IOCP):
         * ReadFile returns ERROR_IO_PENDING, GetOverlappedResult must wait cleanly on ov.Internal
         * even with ov.hEvent == (HANDLE)1, and IOCP must receive ZERO spurious packets. */
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\titania_h28_ioring_pend_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE psrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                       1, 4096, 4096, 0, NULL);
        CHECK(psrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW IoRing pending err=%lu", GetLastError());
        if (psrv != INVALID_HANDLE_VALUE) {
            OVERLAPPED cov; memset(&cov, 0, sizeof cov);
            cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            BOOL cok = ConnectNamedPipe(psrv, &cov);
            DWORD cerr = cok ? 0 : GetLastError();
            CHECK(cok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED,
                  "ConnectNamedPipe err=%lu", (unsigned long)cerr);
            HANDLE pcli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                      FILE_FLAG_OVERLAPPED, NULL);
            CHECK(pcli != INVALID_HANDLE_VALUE, "CreateFileW pipe client err=%lu", GetLastError());
            if (pcli != INVALID_HANDLE_VALUE) {
                if (!cok && cerr == ERROR_IO_PENDING) {
                    DWORD dummy = 0;
                    CHECK(GetOverlappedResult(psrv, &cov, &dummy, TRUE), "ConnectNamedPipe wait");
                }
                HANDLE piocp = CreateIoCompletionPort(pcli, NULL, (ULONG_PTR)0x2803u, 1);
                CHECK(piocp != NULL, "CreateIoCompletionPort pipe client err=%lu", GetLastError());
                /* Spawn delayed writer so SubmitIoRing's ReadFile genuinely hits ERROR_IO_PENDING */
                HANDLE wpipe = psrv;
                HANDLE wt = CreateThread(NULL, 0, pipe_delayed_writer, &wpipe, 0, NULL);
                char pbuf[32]; memset(pbuf, 0, sizeof pbuf);
                IOR_HREF_ phref; memset(&phref, 0, sizeof phref); phref.Kind = 0; phref.Handle.Handle = pcli;
                IOR_BREF_ pbref; memset(&pbref, 0, sizeof pbref); pbref.Kind = 0; pbref.Buffer.Address = pbuf;
                CHECK(pRd(ring, phref, pbref, 16u, 0, (UINT_PTR)0x333u, 0) == S_OK, "BuildIoRingReadFile pipe");
                UINT32 psub = 0;
                CHECK(pSub(ring, 1, 5000, &psub) == S_OK && psub == 1, "SubmitIoRing pending pipe");
                IOR_CQE_ pcqe; memset(&pcqe, 0, sizeof pcqe);
                CHECK(pPop(ring, &pcqe) == S_OK && pcqe.ResultCode == S_OK &&
                      pcqe.UserData == (UINT_PTR)0x333u && pcqe.Information == 16u &&
                      memcmp(pbuf, "PENDING_PIPE_OK", 16) == 0,
                      "PopIoRing pending pipe rc=0x%lx info=%Iu data='%s'",
                      (unsigned long)pcqe.ResultCode, (size_t)pcqe.Information, pbuf);
                if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
                if (piocp) {
                    DWORD pb = 0; ULONG_PTR pk = 0; LPOVERLAPPED ppov = (LPOVERLAPPED)(uintptr_t)0xBAD;
                    BOOL pgot = GetQueuedCompletionStatus(piocp, &pb, &pk, &ppov, 0);
                    CHECK(!pgot && ppov == NULL && GetLastError() == WAIT_TIMEOUT,
                          "spurious IOCP packet on pending pipe IoRing! got=%d pov=%p err=%lu",
                          (int)pgot, (void *)ppov, (unsigned long)GetLastError());
                    CloseHandle(piocp);
                }
                CloseHandle(pcli);
            }
            if (cov.hEvent) CloseHandle(cov.hEvent);
            CloseHandle(psrv);
        }

        CHECK(pCl(ring) == S_OK, "CloseIoRing");
    }
    if (iocp) CloseHandle(iocp);
    CloseHandle(hf);
    DeleteFileW(tfile);
}

/* ============================================================================
 * H28-CORE-03: Handle writeback rollback on unwritable/racing output pointers
 * ============================================================================ */
typedef struct {
    ULONG Flags;
    void *SecurityQos;
    HANDLE ContextHandle;
} ALPC_SEC_ATTR_;
typedef struct {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T MaxMessageLength, MemoryBandwidth, MaxPoolUsage, MaxSectionSize, MaxViewSize, MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PORT_ATTR_;

static void test_h28_core_03_handle_rollback(HMODULE nt, HMODULE k32)
{
    typedef NTSTATUS_ (WINAPI *pNtCreateFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtCreateNamedPipeFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *pNtCreateJobObject_t)(HANDLE *, DWORD, OA_ *);
    typedef NTSTATUS_ (WINAPI *pNtAlpcCreatePort_t)(HANDLE *, OA_ *, ALPC_PORT_ATTR_ *);
    typedef NTSTATUS_ (WINAPI *pNtAlpcCreateSecCtx_t)(HANDLE, ULONG, ALPC_SEC_ATTR_ *);
    typedef NTSTATUS_ (WINAPI *pNtAlpcDeleteSecCtx_t)(HANDLE, ULONG, HANDLE);
    typedef DWORD (WINAPI *pPssCapture_t)(HANDLE, DWORD, DWORD, HANDLE *);
    typedef DWORD (WINAPI *pPssDup_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
    typedef DWORD (WINAPI *pPssFree_t)(HANDLE, HANDLE);

    pNtCreateFile_t          pCF  = (pNtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtCreateNamedPipeFile_t pNP  = (pNtCreateNamedPipeFile_t)(void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    pNtCreateJobObject_t     pJob = (pNtCreateJobObject_t)(void *)GetProcAddress(nt, "NtCreateJobObject");
    pNtAlpcCreatePort_t      pAP  = (pNtAlpcCreatePort_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcCreateSecCtx_t    pASC = (pNtAlpcCreateSecCtx_t)(void *)GetProcAddress(nt, "NtAlpcCreateSecurityContext");
    pNtAlpcDeleteSecCtx_t    pDSC = (pNtAlpcDeleteSecCtx_t)(void *)GetProcAddress(nt, "NtAlpcDeleteSecurityContext");
    pPssCapture_t            pPssC = (pPssCapture_t)(void *)GetProcAddress(k32, "PssCaptureSnapshot");
    pPssDup_t                pPssD = (pPssDup_t)(void *)GetProcAddress(k32, "PssDuplicateSnapshot");
    pPssFree_t               pPssF = (pPssFree_t)(void *)GetProcAddress(k32, "PssFreeSnapshot");
    CHECK(pCF && pNP && pJob && pAP && pASC && pDSC && pPssC && pPssD && pPssF, "H28-CORE-03 APIs missing");
    if (!pCF || !pNP || !pJob || !pAP || !pASC || !pDSC || !pPssC || !pPssD || !pPssF) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && rw, "VirtualAlloc rollback pages");
    if (!ro || !rw) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH], ntpath[MAX_PATH + 16];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h3f", 0, tfile);
    swprintf(ntpath, MAX_PATH + 16, L"\\??\\%ls", tfile);
    USTR_ us_file; init_us(&us_file, ntpath);
    OA_ oa_file; init_oa(&oa_file, &us_file, 0x40 /* OBJ_CASE_INSENSITIVE */);

    WCHAR pipe_name[128];
    swprintf(pipe_name, 128, L"\\Device\\NamedPipe\\titania_h28_pipe_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us_pipe; init_us(&us_pipe, pipe_name);
    OA_ oa_pipe; init_oa(&oa_pipe, &us_pipe, 0x40);
    LARGE_INTEGER pipe_to; pipe_to.QuadPart = -500000LL;

    OA_ oa_job; init_oa(&oa_job, NULL, 0);

    HANDLE src_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(src_ev != NULL, "CreateEventW src_ev");
    HANDLE prot_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(prot_ev != NULL && SetHandleInformation(prot_ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "CreateEventW prot_ev");

    HANDLE base_snap = NULL;
    CHECK(pPssC(GetCurrentProcess(), 0, 0, &base_snap) == ERROR_SUCCESS && base_snap != NULL, "PssCaptureSnapshot base");

    HANDLE alpc_port = NULL;
    ALPC_PORT_ATTR_ apa; memset(&apa, 0, sizeof apa); apa.MaxMessageLength = 256;
    OA_ oa_alpc; init_oa(&oa_alpc, NULL, 0);
    CHECK(pAP(&alpc_port, &oa_alpc, &apa) == ST_SUCCESS && alpc_port != NULL, "NtAlpcCreatePort");

    /* Direct RO output pointer checks */
    DWORD hc0 = get_handle_count();
    IOSB_ iosb = { { 0 }, 0 };
    CHECK(pCF((HANDLE *)ro, FILE_GENERIC_READ | SYNCHRONIZE, &oa_file, &iosb, NULL,
              FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x20, NULL, 0) == ST_ACCESS_VIOLATION,
          "NtCreateFile RO out");
    CHECK(pNP((HANDLE *)ro, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa_pipe, &iosb,
              FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */, 0x20, 0, 0, 0, 255, 4096, 4096, &pipe_to) == ST_ACCESS_VIOLATION,
          "NtCreateNamedPipeFile RO out");
    CHECK(pJob((HANDLE *)ro, JOB_OBJECT_ALL_ACCESS, &oa_job) == ST_ACCESS_VIOLATION, "NtCreateJobObject RO out");
    CHECK(!DuplicateHandle(GetCurrentProcess(), src_ev, GetCurrentProcess(), (HANDLE *)ro, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle fast path RO out");
    CHECK(pPssC(GetCurrentProcess(), 0, 0, (HANDLE *)ro) == ERROR_INVALID_PARAMETER, "PssCaptureSnapshot RO out");
    CHECK(pPssD(GetCurrentProcess(), base_snap, GetCurrentProcess(), (HANDLE *)ro, 0) == ERROR_INVALID_PARAMETER,
          "PssDuplicateSnapshot RO out");
    CHECK(pASC(alpc_port, 0, (ALPC_SEC_ATTR_ *)ro) == ST_ACCESS_VIOLATION, "NtAlpcCreateSecurityContext RO out");
    DWORD hc1 = get_handle_count();
    CHECK(hc1 == hc0, "direct RO calls leaked handles: before=%lu after=%lu", (unsigned long)hc0, (unsigned long)hc1);

    /* Concurrent VirtualProtect RW <-> RO race loops to hit probe->poke window */
    FlipCtx fctx;
    HANDLE ft = start_flipper(&fctx, rw);
    HANDLE *hout = (HANDLE *)rw;

    for (int i = 0; i < 150; i++) {
        IOSB_ io = { { 0 }, 0 };
        NTSTATUS_ st = pCF(hout, FILE_GENERIC_READ | SYNCHRONIZE, &oa_file, &io, NULL,
                           FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0x20, NULL, 0);
        if (st == ST_SUCCESS) {
            HANDLE h = *hout;
            if (h) CloseHandle(h);
        } else {
            CHECK(st == ST_ACCESS_VIOLATION, "NtCreateFile race st=0x%lx", (unsigned long)st);
        }
    }
    for (int i = 0; i < 100; i++) {
        IOSB_ io = { { 0 }, 0 };
        NTSTATUS_ st = pNP(hout, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa_pipe, &io,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, 3 /* FILE_OPEN_IF */, 0x20, 0, 0, 0, 255, 4096, 4096, &pipe_to);
        if (st == ST_SUCCESS) {
            HANDLE h = *hout;
            if (h) CloseHandle(h);
        } else {
            CHECK(st == ST_ACCESS_VIOLATION, "NtCreateNamedPipeFile race st=0x%lx", (unsigned long)st);
        }
    }
    for (int i = 0; i < 150; i++) {
        NTSTATUS_ st = pJob(hout, JOB_OBJECT_ALL_ACCESS, &oa_job);
        if (st == ST_SUCCESS) {
            HANDLE h = *hout;
            if (h) CloseHandle(h);
        } else {
            CHECK(st == ST_ACCESS_VIOLATION, "NtCreateJobObject race st=0x%lx", (unsigned long)st);
        }
    }
    for (int i = 0; i < 200; i++) {
        if (DuplicateHandle(GetCurrentProcess(), src_ev, GetCurrentProcess(), hout, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            HANDLE h = *hout;
            if (h) CloseHandle(h);
        }
        /* Also test DUPLICATE_SAME_ATTRIBUTES with PROTECT_FROM_CLOSE so rollback uses force-close */
        if (DuplicateHandle(GetCurrentProcess(), prot_ev, GetCurrentProcess(), hout, 0, FALSE,
                            DUPLICATE_SAME_ACCESS | 4 /* DUPLICATE_SAME_ATTRIBUTES */)) {
            HANDLE h = *hout;
            if (h) {
                SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                CloseHandle(h);
            }
        }
        /* Pseudo-handle -1 self duplication */
        if (DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), hout, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            HANDLE h = *hout;
            if (h) CloseHandle(h);
        }
    }
    for (int i = 0; i < 80; i++) {
        if (pPssC(GetCurrentProcess(), 0, 0, hout) == ERROR_SUCCESS) {
            HANDLE h = *hout;
            if (h) pPssF(GetCurrentProcess(), h);
        }
        if (pPssD(GetCurrentProcess(), base_snap, GetCurrentProcess(), hout, 0) == ERROR_SUCCESS) {
            HANDLE h = *hout;
            if (h) pPssF(GetCurrentProcess(), h);
        }
    }
    ALPC_SEC_ATTR_ *sa_out = (ALPC_SEC_ATTR_ *)rw;
    for (int i = 0; i < 150; i++) {
        DWORD oldp = 0;
        /* Ensure valid zeroed input whenever writable */
        ALPC_SEC_ATTR_ tmp = { 0, NULL, NULL };
        if (VirtualProtect(rw, 4096, PAGE_READWRITE, &oldp)) *sa_out = tmp;
        NTSTATUS_ st = pASC(alpc_port, 0, sa_out);
        if (st == ST_SUCCESS) {
            HANDLE ch = sa_out->ContextHandle;
            CHECK(ch != NULL, "ALPC sec ctx handle non-null");
            if (ch) CHECK(pDSC(alpc_port, 0, ch) == ST_SUCCESS, "NtAlpcDeleteSecurityContext");
        } else {
            CHECK(st == ST_ACCESS_VIOLATION, "NtAlpcCreateSecurityContext race st=0x%lx", (unsigned long)st);
        }
    }

    stop_flipper(&fctx, ft);
    DWORD hc2 = get_handle_count();
    CHECK(hc2 == hc0, "handle writeback races leaked handles! before=%lu after=%lu",
          (unsigned long)hc0, (unsigned long)hc2);

    CloseHandle(alpc_port);
    pPssF(GetCurrentProcess(), base_snap);
    SetHandleInformation(prot_ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(prot_ev);
    CloseHandle(src_ev);
    DeleteFileW(tfile);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
}

/* ============================================================================
 * H28-CORE-04: Synchronous RegNotifyChangeKeyValue + TerminateThread no leak
 * ============================================================================ */
typedef struct {
    HKEY hkey;
    HANDLE ev;
    HANDLE ready;
} RegNotifyCtx;

static DWORD WINAPI reg_notify_sync_worker(void *arg)
{
    RegNotifyCtx *c = (RegNotifyCtx *)arg;
    SetEvent(c->ready);
    RegNotifyChangeKeyValue(c->hkey, FALSE, REG_NOTIFY_CHANGE_LAST_SET, c->ev, FALSE);
    return 0;
}

static void test_h28_core_04_reg_notify_terminate(void)
{
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Notify", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW err=%ld", r);
    if (r != ERROR_SUCCESS || !hk) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev && ready, "CreateEventW for reg_notify");

    DWORD hc_before = get_handle_count();
    for (int i = 0; i < 8; i++) {
        ResetEvent(ready);
        ResetEvent(ev);
        RegNotifyCtx ctx = { hk, ev, ready };
        HANDLE t = CreateThread(NULL, 0, reg_notify_sync_worker, &ctx, 0, NULL);
        CHECK(t != NULL, "CreateThread reg_notify iter=%d", i);
        if (!t) break;
        WaitForSingleObject(ready, 2000);
        Sleep(25);
        CHECK(TerminateThread(t, 0x2804u), "TerminateThread reg_notify iter=%d", i);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "WaitForSingleObject terminated thread iter=%d", i);
        CloseHandle(t);
    }
    DWORD hc_after = get_handle_count();
    CHECK(hc_after == hc_before, "synchronous RegNotifyChangeKeyValue + TerminateThread leaked handles: before=%lu after=%lu",
          (unsigned long)hc_before, (unsigned long)hc_after);

    CloseHandle(ready);
    CloseHandle(ev);
    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Notify");
}

/* ============================================================================
 * H28-CORE-05: Guarded allocations (NLS prepare, NtQueryDirectoryFile,
 *              RegQueryMultipleValues, PcwCollectData)
 * ============================================================================ */
static void test_h28_core_05_alloc_guards(HMODULE nt)
{
    /* 1. CompareStringW > 256 WCHAR with NORM_IGNOREWIDTH (exercises prepare() heap path) */
    WCHAR s1[600], s2[600];
    for (int i = 0; i < 599; i++) { s1[i] = L'A'; s2[i] = L'a'; }
    s1[599] = s2[599] = 0;
    CHECK(CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE | NORM_IGNOREWIDTH, s1, 599, s2, 599) == CSTR_EQUAL,
          "CompareStringW heap prepare() failed");

    /* 2. RegQueryMultipleValuesW with > 64 values (exercises items try_vec_grow) */
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Multi", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW multi");
    if (r == ERROR_SUCCESS && hk) {
        DWORD val = 0x12345678u;
        CHECK(RegSetValueExW(hk, L"V", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS, "RegSetValueExW V");
        enum { NVALS = 100 };
        VALENTW ents[NVALS];
        for (int i = 0; i < NVALS; i++) {
            memset(&ents[i], 0, sizeof ents[i]);
            ents[i].ve_valuename = (LPWSTR)L"V";
        }
        BYTE buf[NVALS * 8];
        DWORD tot = sizeof buf;
        r = RegQueryMultipleValuesW(hk, ents, NVALS, (LPWSTR)buf, &tot);
        CHECK(r == ERROR_SUCCESS && tot == NVALS * 4, "RegQueryMultipleValuesW 100 entries r=%ld tot=%lu", r, (unsigned long)tot);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Multi");
    }

    /* 3. PcwCreateQuery / PcwAddQueryItem / PcwCollectData */
    typedef NTSTATUS_ (WINAPI *pPcwCreate_t)(HANDLE *, void *);
    typedef NTSTATUS_ (WINAPI *pPcwAdd_t)(HANDLE, ULONG, const USTR_ *, const USTR_ *, const USTR_ *, ULONG, const void *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pPcwCollect_t)(HANDLE, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pPcwClose_t)(HANDLE);
    pPcwCreate_t  pPCr = (pPcwCreate_t)(void *)GetProcAddress(nt, "PcwCreateQuery");
    pPcwAdd_t     pPAd = (pPcwAdd_t)(void *)GetProcAddress(nt, "PcwAddQueryItem");
    pPcwCollect_t pPCo = (pPcwCollect_t)(void *)GetProcAddress(nt, "PcwCollectData");
    pPcwClose_t   pPCl = (pPcwClose_t)(void *)GetProcAddress(nt, "PcwCloseQuery");
    if (pPCr && pPAd && pPCo && pPCl) {
        HANDLE pq = NULL;
        CHECK(pPCr(&pq, NULL) == ST_SUCCESS && pq != NULL, "PcwCreateQuery");
        if (pq) {
            USTR_ cs; init_us(&cs, L"Processor");
            for (ULONG i = 1; i <= 16; i++)
                CHECK(pPAd(pq, i, NULL, &cs, NULL, 0, NULL, 0, 0) == ST_SUCCESS, "PcwAddQueryItem %lu", (unsigned long)i);
            BYTE pbuf[256];
            ULONG ret = 0;
            CHECK(pPCo(pq, pbuf, sizeof pbuf, &ret) == ST_SUCCESS && ret == sizeof(ULONG) + 16 * 2 * sizeof(ULONG),
                  "PcwCollectData ret=%lu", (unsigned long)ret);
            pPCl(pq);
        }
    }
}

/* ============================================================================
 * H28-CORE-06 & H28-CORE-08: Removed artificial caps + CreateRemoteThreadEx
 *                            sa/tid probing & handle rollback
 * ============================================================================ */
typedef struct { DWORD_PTR attr; SIZE_T size; void *value; } PT_ATTR_;
typedef struct { DWORD mask, size, count, pad; DWORD_PTR unk; PT_ATTR_ a[1]; } PT_ATTR_LIST_;

static DWORD WINAPI noop_thread(void *arg) { (void)arg; return 0x2806u; }

static void test_h28_core_06_08_caps_and_createremotethread(HMODULE nt)
{
    /* 1. SetConsoleTitleW > 1024 WCHARs */
    WCHAR orig_title[4096];
    DWORD orig_len = GetConsoleTitleW(orig_title, 4096);
    if (orig_len > 0 || GetLastError() != ERROR_INVALID_HANDLE) {
        enum { TLEN = 2500 };
        WCHAR long_title[TLEN + 1];
        for (int i = 0; i < TLEN; i++) long_title[i] = (WCHAR)(L'A' + (i % 26));
        long_title[TLEN] = 0;
        CHECK(SetConsoleTitleW(long_title), "SetConsoleTitleW(2500) failed err=%lu", GetLastError());
        WCHAR got[TLEN + 16];
        memset(got, 0, sizeof got);
        DWORD gn = GetConsoleTitleW(got, TLEN + 16);
        CHECK(gn == TLEN && wcscmp(got, long_title) == 0,
              "GetConsoleTitleW(2500) mismatch gn=%lu", (unsigned long)gn);
        if (orig_len > 0 && orig_len < 4096) SetConsoleTitleW(orig_title);
    }

    /* 2. CreateRemoteThreadEx with > 64 attributes */
    typedef BOOL (WINAPI *pInitAttr_t)(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD, PSIZE_T);
    typedef void (WINAPI *pDelAttr_t)(LPPROC_THREAD_ATTRIBUTE_LIST);
    typedef HANDLE (WINAPI *pCRTE_t)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPPROC_THREAD_ATTRIBUTE_LIST, LPDWORD);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pInitAttr_t pInit = (pInitAttr_t)(void *)GetProcAddress(k32, "InitializeProcThreadAttributeList");
    pDelAttr_t  pDel  = (pDelAttr_t)(void *)GetProcAddress(k32, "DeleteProcThreadAttributeList");
    pCRTE_t     pCRTE = (pCRTE_t)(void *)GetProcAddress(k32, "CreateRemoteThreadEx");
    CHECK(pInit && pDel && pCRTE, "CreateRemoteThreadEx / ProcThreadAttributeList missing");
    if (pInit && pDel && pCRTE) {
        SIZE_T sz = 0;
        pInit(NULL, 70, 0, &sz);
        CHECK(sz > 0, "InitializeProcThreadAttributeList(70) size");
        PT_ATTR_LIST_ *al = (PT_ATTR_LIST_ *)calloc(1, sz);
        CHECK(al != NULL && pInit((LPPROC_THREAD_ATTRIBUTE_LIST)al, 70, 0, &sz), "InitializeProcThreadAttributeList(70)");
        if (al) {
            GROUP_AFFINITY gaff;
            memset(&gaff, 0, sizeof gaff);
            gaff.Mask = 1;
            al->count = 70;
            al->a[69].attr = 0x00030003u /* PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY */;
            al->a[69].size = sizeof(gaff);
            al->a[69].value = &gaff;
            DWORD tid = 0;
            HANDLE ht = pCRTE(GetCurrentProcess(), NULL, 0, noop_thread, NULL, 0, (LPPROC_THREAD_ATTRIBUTE_LIST)al, &tid);
            CHECK(ht != NULL && tid != 0, "CreateRemoteThreadEx(>64 attrs) failed err=%lu", GetLastError());
            if (ht) {
                CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "CreateRemoteThreadEx(>64 attrs) thread exit");
                DWORD code = 0;
                CHECK(GetExitCodeThread(ht, &code) && code == 0x2806u, "CreateRemoteThreadEx exit code=0x%lx", (unsigned long)code);
                CloseHandle(ht);
            }
            pDel((LPPROC_THREAD_ATTRIBUTE_LIST)al);
            free(al);
        }

        /* H28-CORE-08: CreateRemoteThreadEx bad sa & bad tid must fail cleanly with 0 handle leak */
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(na && ro && rw, "VirtualAlloc CRTE pages");
        DWORD hc0 = get_handle_count();

        HANDLE hbad_sa = pCRTE(GetCurrentProcess(), (LPSECURITY_ATTRIBUTES)na, 0, noop_thread, NULL, CREATE_SUSPENDED, NULL, NULL);
        CHECK(hbad_sa == NULL && GetLastError() == ERROR_NOACCESS,
              "CreateRemoteThreadEx bad sa h=%p err=%lu", (void *)hbad_sa, (unsigned long)GetLastError());

        HANDLE hbad_tid = pCRTE(GetCurrentProcess(), NULL, 0, noop_thread, NULL, CREATE_SUSPENDED, NULL, (LPDWORD)ro);
        CHECK(hbad_tid == NULL && GetLastError() == ERROR_NOACCESS,
              "CreateRemoteThreadEx RO tid h=%p err=%lu", (void *)hbad_tid, (unsigned long)GetLastError());

        /* Race tid page RW <-> RO while creating suspended threads */
        FlipCtx fctx;
        HANDLE ft = start_flipper(&fctx, rw);
        for (int i = 0; i < 40; i++) {
            HANDLE ht = pCRTE(GetCurrentProcess(), NULL, 0, noop_thread, NULL, CREATE_SUSPENDED, NULL, (LPDWORD)rw);
            if (ht) {
                TerminateThread(ht, 0);
                WaitForSingleObject(ht, 5000);
                CloseHandle(ht);
            } else {
                CHECK(GetLastError() == ERROR_NOACCESS, "CreateRemoteThreadEx race tid err=%lu", (unsigned long)GetLastError());
            }
        }
        stop_flipper(&fctx, ft);

        DWORD hc1 = get_handle_count();
        CHECK(hc1 == hc0, "CreateRemoteThreadEx bad sa/tid leaked handles: before=%lu after=%lu",
              (unsigned long)hc0, (unsigned long)hc1);

        VirtualFree(na, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(rw, 0, MEM_RELEASE);
    }

    /* 3. RtlDosSearchPath_U with > 65536-WCHAR paths and > 1024-WCHAR ext */
    typedef ULONG (WINAPI *pDSP_t)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, WCHAR *, WCHAR **);
    pDSP_t pDSP = (pDSP_t)(void *)GetProcAddress(nt, "RtlDosSearchPath_U");
    CHECK(pDSP != NULL, "RtlDosSearchPath_U missing");
    if (pDSP) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"h6p", 0, tfile);
        const WCHAR *base = wcsrchr(tfile, L'\\');
        CHECK(base != NULL, "temp file basename");
        if (base) {
            base++;
            /* Build > 66000-WCHAR semicolon-separated paths ending with tdir */
            size_t cap = 67000;
            WCHAR *big_paths = (WCHAR *)malloc(cap * sizeof(WCHAR));
            CHECK(big_paths != NULL, "malloc big_paths");
            if (big_paths) {
                size_t pos = 0;
                const WCHAR dummy[] = L"C:\\no_such_h28_dir_0123456789;";
                size_t dlen = wcslen(dummy);
                while (pos + dlen + MAX_PATH + 2 < cap) {
                    memcpy(big_paths + pos, dummy, dlen * sizeof(WCHAR));
                    pos += dlen;
                }
                wcscpy(big_paths + pos, tdir);
                CHECK(wcslen(big_paths) > 65536, "big_paths len=%Iu", wcslen(big_paths));
                WCHAR out[MAX_PATH];
                memset(out, 0, sizeof out);
                ULONG got = pDSP(big_paths, base, NULL, sizeof out, out, NULL);
                CHECK(got > 0 && got / sizeof(WCHAR) == wcslen(out),
                      "RtlDosSearchPath_U(>65536 paths) failed got=%lu", (unsigned long)got);
                free(big_paths);
            }
            /* Also test > 1024-WCHAR ext (search name already has extension so ext is ignored after validation) */
            WCHAR big_ext[1200];
            big_ext[0] = L'.';
            for (int i = 1; i < 1199; i++) big_ext[i] = L'x';
            big_ext[1199] = 0;
            WCHAR out2[MAX_PATH];
            memset(out2, 0, sizeof out2);
            ULONG got2 = pDSP(tdir, base, big_ext, sizeof out2, out2, NULL);
            CHECK(got2 > 0, "RtlDosSearchPath_U(>1024 ext) failed got=%lu", (unsigned long)got2);
        }
        DeleteFileW(tfile);
    }
}

/* ============================================================================
 * H28-CORE-07: RegLoadMUIStringW cbOutBuf==0 + REG_MUI_STRING_TRUNCATE ->
 *              ERROR_MORE_DATA, and bad pcbData -> ERROR_NOACCESS (no leak)
 * ============================================================================ */
static void test_h28_core_07_reg_mui(void)
{
    WCHAR exe_dir[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    WCHAR *sl = wcsrchr(exe_dir, L'\\');
    if (sl) *sl = 0;

    WCHAR u32ext[MAX_PATH];
    swprintf(u32ext, MAX_PATH, L"%ls\\user32ext.exe", exe_dir);
    if (GetFileAttributesW(u32ext) == INVALID_FILE_ATTRIBUTES) {
        /* Fallback to current directory */
        GetCurrentDirectoryW(MAX_PATH, exe_dir);
    }

    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Mui", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW mui");
    if (r != ERROR_SUCCESS || !hk) return;

    const WCHAR mui_val[] = L"@user32ext.exe,-2";
    CHECK(RegSetValueExW(hk, L"Mui", 0, REG_SZ, (const BYTE *)mui_val, sizeof mui_val) == ERROR_SUCCESS,
          "RegSetValueExW Mui");

    /* cbOutBuf == 0 with REG_MUI_STRING_TRUNCATE MUST return ERROR_MORE_DATA and not touch buf */
    WCHAR canary[16];
    for (int i = 0; i < 16; i++) canary[i] = 0x5A5Au;
    r = RegLoadMUIStringW(hk, L"Mui", canary, 0, NULL, 1 /* REG_MUI_STRING_TRUNCATE */, exe_dir);
    CHECK(r == ERROR_MORE_DATA && canary[0] == 0x5A5Au,
          "RegLoadMUIStringW(cb=0, TRUNCATE) r=%ld canary=0x%04x", r, (unsigned)canary[0]);

    /* cbOutBuf == 2 (1 WCHAR) with REG_MUI_STRING_TRUNCATE returns ERROR_SUCCESS and writes NUL */
    canary[0] = 0x5A5Au; canary[1] = 0x5A5Au;
    r = RegLoadMUIStringW(hk, L"Mui", canary, 2, NULL, 1 /* REG_MUI_STRING_TRUNCATE */, exe_dir);
    CHECK(r == ERROR_SUCCESS && canary[0] == 0 && canary[1] == 0x5A5Au,
          "RegLoadMUIStringW(cb=2, TRUNCATE) r=%ld c0=0x%04x c1=0x%04x", r, (unsigned)canary[0], (unsigned)canary[1]);

    /* Bad/RO pcbData returns ERROR_NOACCESS without crashing or leaking HMODULE */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && rw, "VirtualAlloc mui pages");
    if (ro && rw) {
        WCHAR out[64];
        r = RegLoadMUIStringW(hk, L"Mui", out, sizeof out, (DWORD *)ro, 0, exe_dir);
        CHECK(r == ERROR_NOACCESS, "RegLoadMUIStringW RO pcbData r=%ld", r);

        /* Race pcbData RW <-> RO */
        FlipCtx fctx;
        HANDLE ft = start_flipper(&fctx, rw);
        for (int i = 0; i < 60; i++) {
            r = RegLoadMUIStringW(hk, L"Mui", out, sizeof out, (DWORD *)rw, 0, exe_dir);
            CHECK(r == ERROR_SUCCESS || r == ERROR_NOACCESS, "RegLoadMUIStringW race pcbData r=%ld", r);
        }
        stop_flipper(&fctx, ft);
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(rw, 0, MEM_RELEASE);
    }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH28Mui");
}

int main(void)
{
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core DLLs loaded");
    if (!nt || !k32 || !kb) return 1;

    test_h28_core_01_file_cache(kb);
    test_h28_core_02_ioring_iocp(kb);
    test_h28_core_03_handle_rollback(nt, k32);
    test_h28_core_04_reg_notify_terminate();
    test_h28_core_05_alloc_guards(nt);
    test_h28_core_06_08_caps_and_createremotethread(nt);
    test_h28_core_07_reg_mui();

    printf("test_h28_core_nt_fs_io_1440: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_H28_CORE_NT_FS_IO_1440 OK\n");
        return 0;
    }
    return 1;
}
