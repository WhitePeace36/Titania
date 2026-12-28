/*
 * test_h23_s1_core_1440.c — Bug Hunt 23 Slice 1 Core regression tests.
 * Pins:
 *   H23-S1-01: LdrQueryProcessModuleInformation safe copy under tt_loader_lock
 *   H23-S1-03: WriteConsoleW embedded NUL preservation (no strlen/wcslen truncation)
 *   H23-S1-05: ALPC completion list invalid-handle rejection & PortChannel keying across dup handles
 *   H23-S1-06: kernelbase IoRing retains event/file refs after original HANDLEs are closed
 *   H23-S1-07: Probe-before-handle precedence on NtCancelSynchronousIoFile,
 *              NtAlpcOpenSenderProcess, NtAlpcOpenSenderThread (plus Win11
 *              handle-before-timeout parity on NtSubmitIoRing)
 *   H23-S1-08: Unified WorkOnBehalfTicket via live guest TEB + Rtl* + Tp*
 *   H23-S1-09: kernelbase AddScopedPolicyIDAce parity + ACL_REVISION3 in AddScopedPolicyIDAce/AddResourceAttributeAce
 *   H23-S1-10: RtlSidHashLookup > 1024 SIDs & AppXUpdatePackageCapabilities > 4096 caps
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_OK               ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_VIOLATION ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE   ((NTSTATUS_)0xC0000008L)
#define ST_OBJECT_TYPE_MM   ((NTSTATUS_)0xC0000024L)

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CID_;

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    CID_ ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    } u3;
} PORT_MSG_;

typedef struct {
    ULONG Flags;
    ULONG SecurityQos[3];
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSize;
    ULONG DupObjectTypes;
    ULONG Reserved;
} ALPC_PA_;

typedef struct {
    union { NTSTATUS_ Status; void *Pointer; } u;
    ULONG_PTR Information;
} IOSB_;

static uint8_t *current_teb(void)
{
#ifdef _WIN64
    return (uint8_t *)__readgsqword(0x30);
#else
    return (uint8_t *)__readfsdword(0x18);
#endif
}

/* ============================================================================
 * H23-S1-01: LdrQueryProcessModuleInformation safe guest copy under loader lock
 * ============================================================================ */
static void test_h23_s1_01_ldr_unmapped_name(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pLdrQ_t)(void *, ULONG, ULONG *);
    pLdrQ_t pLdrQ = (pLdrQ_t)(void *)GetProcAddress(nt, "LdrQueryProcessModuleInformation");
    CHECK(pLdrQ != NULL, "resolve LdrQueryProcessModuleInformation");
    if (!pLdrQ) return;

    uint8_t *teb = current_teb();
#ifdef _WIN64
    uint8_t *peb = *(uint8_t **)(teb + 0x60);
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    const size_t full_name_off = 0x48;
#else
    uint8_t *peb = *(uint8_t **)(teb + 0x30);
    uint8_t *ldr = *(uint8_t **)(peb + 0x0C);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x0C);
    const size_t full_name_off = 0x24;
#endif
    uint8_t *entry = (uint8_t *)head->Flink;
    CHECK(entry && entry != (uint8_t *)head, "H23-S1-01: valid InLoadOrder entry");
    if (!entry || entry == (uint8_t *)head) return;

    US_ *full_name = (US_ *)(entry + full_name_off);
    WCHAR *saved_buf = full_name->Buffer;

    void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "H23-S1-01: VirtualAlloc PAGE_NOACCESS");
    if (!bad_page) return;

    ULONG need = 0;
    full_name->Buffer = (WCHAR *)bad_page;
    NTSTATUS_ st1 = pLdrQ(NULL, 0, &need);
    void *mod_buf = need ? malloc(need + 512) : NULL;
    NTSTATUS_ st2 = mod_buf ? pLdrQ(mod_buf, need + 512, &need) : -1;
    full_name->Buffer = saved_buf;

    CHECK(st1 == (NTSTATUS_)0xC0000004L && need > 0, "H23-S1-01: size query survived unmapped name st=0x%lx", (unsigned long)st1);
    CHECK(st2 == ST_OK, "H23-S1-01: full query survived unmapped name st=0x%lx", (unsigned long)st2);
    /* Verify tt_loader_lock was NOT leaked by calling another loader API */
    HMODULE k32 = LoadLibraryA("kernel32.dll");
    CHECK(k32 != NULL, "H23-S1-01: loader lock still healthy after unmapped name");
    if (k32) FreeLibrary(k32);
    free(mod_buf);
    VirtualFree(bad_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * H23-S1-03: Console embedded NUL preservation (WriteConsoleW)
 * ============================================================================ */
static void test_h23_s1_03_console_nul(void)
{
    /* Screen buffer path */
    HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE,
                                          NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    if (sb != INVALID_HANDLE_VALUE) {
        WCHAR msg[6] = { L'A', L'B', 0, L'C', L'D', L'E' };
        DWORD wn = 0;
        BOOL ok = WriteConsoleW(sb, msg, 6, &wn, NULL);
        CHECK(ok && wn == 6, "H23-S1-03: WriteConsoleW screenbuf ok=%d wn=%lu", (int)ok, (unsigned long)wn);
        WCHAR got[8] = {0};
        DWORD rn = 0;
        COORD orig = { 0, 0 };
        if (ReadConsoleOutputCharacterW(sb, got, 6, orig, &rn) && rn >= 6) {
            CHECK(got[0] == L'A' && got[1] == L'B' && got[3] == L'C' && got[4] == L'D' && got[5] == L'E',
                  "H23-S1-03: screenbuf preserved chars past NUL: %x %x %x %x %x %x",
                  got[0], got[1], got[2], got[3], got[4], got[5]);
        }
        CloseHandle(sb);
    }

    /* ConPTY / TTY path: child's stdout is a real PTY -> write_console_w_host -> WriteFile -> tt_console_written */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef HRESULT (WINAPI *pCreatePC_t)(COORD, HANDLE, HANDLE, DWORD, void **);
    typedef void    (WINAPI *pClosePC_t)(void *);
    pCreatePC_t pCreatePC = (pCreatePC_t)(void *)GetProcAddress(k32, "CreatePseudoConsole");
    pClosePC_t  pClosePC  = (pClosePC_t)(void *)GetProcAddress(k32, "ClosePseudoConsole");
    if (!pCreatePC || !pClosePC) return;

    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, NULL, 0) || !CreatePipe(&out_r, &out_w, NULL, 0)) {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        return;
    }
    void *hpc = NULL;
    COORD sz = { 80, 25 };
    HRESULT hr = pCreatePC(sz, in_r, out_w, 0, &hpc);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (SUCCEEDED(hr) && hpc) {
        SIZE_T attr_sz = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
        LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, attr_sz);
        if (al && InitializeProcThreadAttributeList(al, 1, 0, &attr_sz) &&
            UpdateProcThreadAttribute(al, 0, 0x00020016 /* PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE */,
                                      hpc, sizeof(hpc), NULL, NULL)) {
            WCHAR exe[MAX_PATH] = {0};
            GetModuleFileNameW(NULL, exe, MAX_PATH);
            WCHAR cmd[MAX_PATH + 32];
            swprintf(cmd, MAX_PATH + 32, L"\"%s\" --pty-child", exe);
            STARTUPINFOEXW si;
            memset(&si, 0, sizeof si);
            si.StartupInfo.cb = sizeof si;
            si.lpAttributeList = al;
            PROCESS_INFORMATION pi;
            memset(&pi, 0, sizeof pi);
            if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT,
                               NULL, NULL, &si.StartupInfo, &pi)) {
                WaitForSingleObject(pi.hProcess, 3000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                pClosePC(hpc);
                hpc = NULL;
                char buf[256];
                DWORD total = 0, avail = 0;
                for (int tries = 0; tries < 20 && total < sizeof(buf) - 1; tries++) {
                    if (!PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL) || avail == 0) {
                        Sleep(10);
                        continue;
                    }
                    DWORD got = 0;
                    DWORD want = avail < (sizeof(buf) - 1 - total) ? avail : (sizeof(buf) - 1 - total);
                    if (!ReadFile(out_r, buf + total, want, &got, NULL) || !got) break;
                    total += got;
                }
                int found_cd = 0;
                for (DWORD i = 0; i + 1 < total; i++) {
                    if (buf[i] == 'Z' && buf[i + 1] == 'Q') { found_cd = 1; break; }
                }
                CHECK(found_cd, "H23-S1-03: ConPTY child WriteConsoleW preserved 'ZQ' after embedded NUL (total=%lu)", (unsigned long)total);
            }
            DeleteProcThreadAttributeList(al);
        }
        free(al);
        if (hpc) pClosePC(hpc);
    }
    CloseHandle(in_w);
    CloseHandle(out_r);
}

/* ============================================================================
 * H23-S1-05: ALPC completion list invalid-handle rejection & dup-handle keying
 * ============================================================================ */
static void test_h23_s1_05_alpc_cl(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pCreate_t)(HANDLE *, OA_ *, ALPC_PA_ *);
    typedef NTSTATUS_ (WINAPI *pReg_t)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pUnreg_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pRundown_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pAdj_t)(HANDLE, ULONG);

    pCreate_t  pCreate  = (pCreate_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pReg_t     pReg     = (pReg_t)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pUnreg_t   pUnreg   = (pUnreg_t)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    pRundown_t pRundown = (pRundown_t)(void *)GetProcAddress(nt, "AlpcRundownCompletionList");
    pAdj_t     pAdj     = (pAdj_t)(void *)GetProcAddress(nt, "AlpcAdjustCompletionListConcurrencyCount");
    CHECK(pCreate && pReg && pUnreg && pRundown && pAdj, "H23-S1-05: resolve ALPC CL APIs");
    if (!pCreate || !pReg || !pUnreg || !pRundown || !pAdj) return;

    BYTE cl_buf[256] = {0};
    BYTE cl_buf2[256] = {0};

    /* Bogus handle & non-ALPC handle must fail and NOT leak cl_buf */
    NTSTATUS_ st_bad = pReg((HANDLE)(uintptr_t)0x51440u, cl_buf, sizeof(cl_buf), 1, 0);
    CHECK(st_bad == ST_INVALID_HANDLE, "H23-S1-05: bogus handle -> INVALID_HANDLE (got 0x%lx)", (unsigned long)st_bad);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "H23-S1-05: CreateEventW");
    if (ev) {
        NTSTATUS_ st_ev = pReg(ev, cl_buf, sizeof(cl_buf), 1, 0);
        CHECK(st_ev == ST_OBJECT_TYPE_MM, "H23-S1-05: event handle -> OBJECT_TYPE_MISMATCH (got 0x%lx)", (unsigned long)st_ev);
        CloseHandle(ev);
    }

    ALPC_PA_ pa;
    memset(&pa, 0, sizeof pa);
    pa.MaxMessageLength = 512;
    HANDLE p1 = NULL, p2 = NULL, p3 = NULL;
    CHECK(pCreate(&p1, NULL, &pa) == ST_OK && p1 != NULL, "H23-S1-05: NtAlpcCreatePort #1");
    if (!p1) return;

    /* cl_buf was NOT leaked by the failed bogus/event calls, so registering on p1 succeeds */
    CHECK(pReg(p1, cl_buf, sizeof(cl_buf), 1, 0) == ST_OK, "H23-S1-05: register on real port p1");

    /* Duplicate p1 -> p2, close p1, verify Adjust/Rundown/Unregister work via p2 */
    CHECK(DuplicateHandle(GetCurrentProcess(), p1, GetCurrentProcess(), &p2, 0, FALSE, DUPLICATE_SAME_ACCESS) && p2,
          "H23-S1-05: DuplicateHandle p1->p2");
    CloseHandle(p1);

    /* Open another port p3 (may reuse p1's slot) and register cl_buf2: must not collide! */
    CHECK(pCreate(&p3, NULL, &pa) == ST_OK && p3 != NULL, "H23-S1-05: NtAlpcCreatePort p3");
    if (p3) {
        CHECK(pReg(p3, cl_buf2, sizeof(cl_buf2), 1, 0) == ST_OK, "H23-S1-05: register cl_buf2 on p3 (slot reuse safe)");
    }

    if (p2) {
        CHECK(pAdj(p2, 4) == ST_OK, "H23-S1-05: AlpcAdjustCompletionListConcurrencyCount via dup p2");
        CHECK(pRundown(p2) == ST_OK, "H23-S1-05: AlpcRundownCompletionList via dup p2");
        CHECK(pUnreg(p2) == ST_OK, "H23-S1-05: AlpcUnregisterCompletionList via dup p2");
        CloseHandle(p2);
    }
    if (p3) {
        CHECK(pUnreg(p3) == ST_OK, "H23-S1-05: unregister p3");
        CloseHandle(p3);
    }
}

/* ============================================================================
 * H23-S1-06: kernelbase IoRing retains refs after closing event/file handles
 * ============================================================================ */
typedef struct { DWORD Required; DWORD Advisory; } IOR_FL_;
typedef struct { int Kind; union { HANDLE Handle; UINT32 Index; } Handle; } IOR_HREF_;
typedef struct { int Kind; union { void *Address; struct { UINT32 Index; UINT32 Offset; } IndexAndOffset; } Buffer; } IOR_BREF_;
typedef struct { UINT_PTR UserData; HRESULT ResultCode; ULONG_PTR Information; } IOR_CQE_;

typedef struct {
    HANDLE pipe_w;
    const char *data;
    DWORD len;
} DELAYED_WRITE_CTX_;

static DWORD WINAPI delayed_pipe_writer(void *arg)
{
    DELAYED_WRITE_CTX_ *c = (DELAYED_WRITE_CTX_ *)arg;
    Sleep(30);
    DWORD nw = 0;
    WriteFile(c->pipe_w, c->data, c->len, &nw, NULL);
    return 0;
}

static void test_h23_s1_06_ioring_refs(HMODULE kb)
{
    typedef HRESULT (WINAPI *pCr_t)(DWORD, IOR_FL_, UINT32, UINT32, HANDLE *);
    typedef HRESULT (WINAPI *pCl_t)(HANDLE);
    typedef HRESULT (WINAPI *pSetEv_t)(HANDLE, HANDLE);
    typedef HRESULT (WINAPI *pRegF_t)(HANDLE, UINT32, const HANDLE *, UINT_PTR);
    typedef HRESULT (WINAPI *pRd_t)(HANDLE, IOR_HREF_, IOR_BREF_, UINT32, UINT64, UINT_PTR, DWORD);
    typedef HRESULT (WINAPI *pFl_t)(HANDLE, IOR_HREF_, DWORD, UINT_PTR, DWORD);
    typedef HRESULT (WINAPI *pSub_t)(HANDLE, UINT32, UINT32, UINT32 *);
    typedef HRESULT (WINAPI *pPop_t)(HANDLE, IOR_CQE_ *);

    pCr_t    pCr    = (pCr_t)(void *)GetProcAddress(kb, "CreateIoRing");
    pCl_t    pCl    = (pCl_t)(void *)GetProcAddress(kb, "CloseIoRing");
    pSetEv_t pSetEv = (pSetEv_t)(void *)GetProcAddress(kb, "SetIoRingCompletionEvent");
    pRegF_t  pRegF  = (pRegF_t)(void *)GetProcAddress(kb, "BuildIoRingRegisterFileHandles");
    pRd_t    pRd    = (pRd_t)(void *)GetProcAddress(kb, "BuildIoRingReadFile");
    pFl_t    pFl    = (pFl_t)(void *)GetProcAddress(kb, "BuildIoRingFlushFile");
    pSub_t   pSub   = (pSub_t)(void *)GetProcAddress(kb, "SubmitIoRing");
    pPop_t   pPop   = (pPop_t)(void *)GetProcAddress(kb, "PopIoRingCompletion");
    CHECK(pCr && pCl && pSetEv && pRegF && pRd && pFl && pSub && pPop, "H23-S1-06: resolve IoRing APIs");
    if (!pCr || !pCl || !pSetEv || !pRegF || !pRd || !pFl || !pSub || !pPop) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h23", 0, tfile);
    const char payload[] = "IORING_H23_S1_06_DATA";
    HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H23-S1-06: CreateFileW");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wn = 0;
    CHECK(WriteFile(hf, payload, (DWORD)sizeof(payload), &wn, NULL) && wn == sizeof(payload), "H23-S1-06: WriteFile");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_obs = NULL;
    CHECK(ev && DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_obs, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "H23-S1-06: create & dup completion event");

    HANDLE ring = NULL;
    IOR_FL_ fl = { 0, 0 };
    CHECK(pCr(300u, fl, 16, 32, &ring) == S_OK && ring != NULL, "H23-S1-06: CreateIoRing");
    if (ring && ev && ev_obs) {
        CHECK(pSetEv(ring, ev) == S_OK, "H23-S1-06: SetIoRingCompletionEvent");
        /* Close original event handle immediately and reuse its slot with a dummy event */
        CloseHandle(ev);
        ev = NULL;
        HANDLE decoy_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

        CHECK(pRegF(ring, 1, &hf, 100) == S_OK, "H23-S1-06: BuildIoRingRegisterFileHandles");
        UINT32 sub = 0;
        CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1, "H23-S1-06: SubmitIoRing reg_files");
        IOR_CQE_ cqe;
        memset(&cqe, 0, sizeof cqe);
        CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK && cqe.UserData == 100,
              "H23-S1-06: reg_files CQE hr=0x%lx", (unsigned long)cqe.ResultCode);
        CHECK(WaitForSingleObject(ev_obs, 0) == WAIT_OBJECT_0,
              "H23-S1-06: completion event signaled after original handle closed");
        if (decoy_ev) {
            CHECK(WaitForSingleObject(decoy_ev, 0) == WAIT_TIMEOUT,
                  "H23-S1-06: decoy event reusing slot NOT signaled");
        }
        ResetEvent(ev_obs);

        /* Close original file handle immediately and open a decoy handle */
        CloseHandle(hf);
        hf = INVALID_HANDLE_VALUE;
        HANDLE decoy_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);

        char rbuf[64] = {0};
        IOR_HREF_ href; memset(&href, 0, sizeof href); href.Kind = 1; href.Handle.Index = 0;
        IOR_BREF_ bref; memset(&bref, 0, sizeof bref); bref.Kind = 0; bref.Buffer.Address = rbuf;
        CHECK(pRd(ring, href, bref, (UINT32)sizeof(payload), 0, 200, 0) == S_OK, "H23-S1-06: BuildIoRingReadFile(idx=0)");
        CHECK(pFl(ring, href, 0, 201, 0) == S_OK, "H23-S1-06: BuildIoRingFlushFile(idx=0)");
        sub = 0;
        CHECK(pSub(ring, 2, 2000, &sub) == S_OK && sub == 2, "H23-S1-06: SubmitIoRing read+flush post-close");

        memset(&cqe, 0, sizeof cqe);
        CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK && cqe.UserData == 200 &&
              cqe.Information == sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0,
              "H23-S1-06: registered file READ survived CloseHandle (hr=0x%lx info=%lu)",
              (unsigned long)cqe.ResultCode, (unsigned long)cqe.Information);
        memset(&cqe, 0, sizeof cqe);
        CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK && cqe.UserData == 201,
              "H23-S1-06: registered file FLUSH survived CloseHandle (hr=0x%lx)", (unsigned long)cqe.ResultCode);
        CHECK(WaitForSingleObject(ev_obs, 0) == WAIT_OBJECT_0,
              "H23-S1-06: completion event signaled again after post-close I/O");

        /* Pending overlapped registered pipe read after CloseHandle (exercises tt_ov_wait_file_obj) */
        WCHAR pname[96];
        swprintf(pname, 96, L"\\\\.\\pipe\\titania_h23_ioring_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE psrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                       1, 4096, 4096, 0, NULL);
        if (psrv != INVALID_HANDLE_VALUE) {
            HANDLE pcli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                      OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (pcli != INVALID_HANDLE_VALUE) {
                CHECK(pRegF(ring, 1, &pcli, 300) == S_OK, "H23-S1-06: reg overlapped pipe");
                sub = 0;
                CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1, "H23-S1-06: submit reg overlapped pipe");
                memset(&cqe, 0, sizeof cqe);
                CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK, "H23-S1-06: reg overlapped pipe CQE");
                CloseHandle(pcli);
                pcli = INVALID_HANDLE_VALUE;

                const char async_msg[] = "ASYNC_IORING_OK!";
                DELAYED_WRITE_CTX_ wctx = { psrv, async_msg, (DWORD)sizeof(async_msg) };
                HANDLE wt = CreateThread(NULL, 0, delayed_pipe_writer, &wctx, 0, NULL);
                CHECK(wt != NULL, "H23-S1-06: spawn delayed pipe writer");
                if (wt) {
                    char abuf[64] = {0};
                    IOR_BREF_ abref; memset(&abref, 0, sizeof abref); abref.Kind = 0; abref.Buffer.Address = abuf;
                    CHECK(pRd(ring, href, abref, (UINT32)sizeof(async_msg), 0, 301, 0) == S_OK,
                          "H23-S1-06: BuildIoRingReadFile pending overlapped pipe");
                    sub = 0;
                    CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1,
                          "H23-S1-06: SubmitIoRing pending overlapped pipe");
                    memset(&cqe, 0, sizeof cqe);
                    CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK && cqe.UserData == 301 &&
                          cqe.Information == sizeof(async_msg) && memcmp(abuf, async_msg, sizeof(async_msg)) == 0,
                          "H23-S1-06: pending overlapped registered pipe read survived CloseHandle (hr=0x%lx info=%lu)",
                          (unsigned long)cqe.ResultCode, (unsigned long)cqe.Information);
                    WaitForSingleObject(wt, 3000);
                    CloseHandle(wt);
                }
            }
            CloseHandle(psrv);
        }

        if (decoy_ev2) CloseHandle(decoy_ev2);
        if (decoy_ev) CloseHandle(decoy_ev);
        CHECK(pCl(ring) == S_OK, "H23-S1-06: CloseIoRing");
    }
    if (ev) CloseHandle(ev);
    if (ev_obs) CloseHandle(ev_obs);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(tfile);
}

/* ============================================================================
 * H23-S1-07: Probe-before-handle precedence in 4 Nt* syscalls
 * ============================================================================ */
static void test_h23_s1_07_probe_before_handle(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pCancelSync_t)(HANDLE, void *, IOSB_ *);
    typedef NTSTATUS_ (WINAPI *pSubmitRing_t)(HANDLE, ULONG, ULONG, const int64_t *);
    typedef NTSTATUS_ (WINAPI *pOpenProc_t)(HANDLE *, HANDLE, PORT_MSG_ *, ULONG, DWORD, const OA_ *);
    typedef NTSTATUS_ (WINAPI *pOpenThr_t)(HANDLE *, HANDLE, PORT_MSG_ *, ULONG, DWORD, const OA_ *);

    pCancelSync_t pCancelSync = (pCancelSync_t)(void *)GetProcAddress(nt, "NtCancelSynchronousIoFile");
    pSubmitRing_t pSubmitRing = (pSubmitRing_t)(void *)GetProcAddress(nt, "NtSubmitIoRing");
    pOpenProc_t   pOpenProc   = (pOpenProc_t)(void *)GetProcAddress(nt, "NtAlpcOpenSenderProcess");
    pOpenThr_t    pOpenThr    = (pOpenThr_t)(void *)GetProcAddress(nt, "NtAlpcOpenSenderThread");
    CHECK(pCancelSync && pSubmitRing && pOpenProc && pOpenThr, "H23-S1-07: resolve 4 Nt syscalls");

    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "H23-S1-07: VirtualAlloc PAGE_NOACCESS");
    if (!bad) return;

    HANDLE bogus = (HANDLE)(uintptr_t)0xDEAD4u;
    if (pCancelSync) {
        NTSTATUS_ st = pCancelSync(bogus, NULL, (IOSB_ *)bad);
        CHECK(st == ST_ACCESS_VIOLATION, "H23-S1-07: NtCancelSynchronousIoFile(bogus, bad status) -> AV (got 0x%lx)", (unsigned long)st);
    }
    if (pSubmitRing) {
        NTSTATUS_ st = pSubmitRing(bogus, 0, 0, (const int64_t *)bad);
        CHECK(st == ST_INVALID_HANDLE, "H23-S1-07: NtSubmitIoRing(bogus, bad timeout) -> INVALID_HANDLE (got 0x%lx)", (unsigned long)st);
        NTSTATUS_ st_p = pSubmitRing((HANDLE)(LONG_PTR)-2, 0, 0, (const int64_t *)bad);
        CHECK(st_p == ST_OBJECT_TYPE_MM, "H23-S1-07: NtSubmitIoRing(pseudo -2, bad timeout) -> OBJECT_TYPE_MISMATCH (got 0x%lx)", (unsigned long)st_p);
    }
    PORT_MSG_ msg;
    memset(&msg, 0, sizeof msg);
    HANDLE out_h = NULL;
    if (pOpenProc) {
        NTSTATUS_ st = pOpenProc(&out_h, bogus, &msg, 0, PROCESS_QUERY_INFORMATION, (const OA_ *)bad);
        CHECK(st == ST_ACCESS_VIOLATION, "H23-S1-07: NtAlpcOpenSenderProcess(bogus, bad oa) -> AV (got 0x%lx)", (unsigned long)st);
    }
    if (pOpenThr) {
        NTSTATUS_ st = pOpenThr(&out_h, bogus, &msg, 0, THREAD_QUERY_INFORMATION, (const OA_ *)bad);
        CHECK(st == ST_ACCESS_VIOLATION, "H23-S1-07: NtAlpcOpenSenderThread(bogus, bad oa) -> AV (got 0x%lx)", (unsigned long)st);
    }
    VirtualFree(bad, 0, MEM_RELEASE);
}

/* ============================================================================
 * H23-S1-08: Unified WorkOnBehalfTicket via live guest TEB + Rtl* + Tp*
 * ============================================================================ */
static void test_h23_s1_08_wob_ticket(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pRtlGet_t)(ULONG64 *, ULONG *);
    typedef NTSTATUS_ (WINAPI *pRtlSet_t)(const ULONG64 *);
    typedef NTSTATUS_ (WINAPI *pRtlClr_t)(void);
    typedef NTSTATUS_ (WINAPI *pTpSet_t)(void *, const ULONG64 *);
    typedef NTSTATUS_ (WINAPI *pTpClr_t)(void *);

    pRtlGet_t pRtlGet = (pRtlGet_t)(void *)GetProcAddress(nt, "RtlGetThreadWorkOnBehalfTicket");
    pRtlSet_t pRtlSet = (pRtlSet_t)(void *)GetProcAddress(nt, "RtlSetThreadWorkOnBehalfTicket");
    pRtlClr_t pRtlClr = (pRtlClr_t)(void *)GetProcAddress(nt, "RtlClearThreadWorkOnBehalfTicket");
    pTpSet_t  pTpSet  = (pTpSet_t)(void *)GetProcAddress(nt, "TpWorkOnBehalfSetTicket");
    pTpClr_t  pTpClr  = (pTpClr_t)(void *)GetProcAddress(nt, "TpWorkOnBehalfClearTicket");
    CHECK(pRtlGet && pRtlSet && pRtlClr && pTpSet && pTpClr, "H23-S1-08: resolve WOB APIs");
    if (!pRtlGet || !pRtlSet || !pRtlClr || !pTpSet || !pTpClr) return;

    uint8_t *teb = current_teb();
#ifdef _WIN64
    const size_t wob_off = 0x2B8;
#else
    const size_t wob_off = 0x19C;
#endif
    ULONG64 t1 = 0x1122334455667788ULL, t2 = 0xAABBCCDDEEFF0011ULL, t3 = 0xCAFEBABE12345678ULL;
    ULONG64 got = 0, teb_val = 0;
    ULONG flags = 0xFFu;

    /* TpSet -> RtlGet + TEB */
    CHECK(pTpSet(NULL, &t1) == ST_OK, "H23-S1-08: TpWorkOnBehalfSetTicket");
    CHECK(pRtlGet(&got, &flags) == ST_OK && got == t1 && flags == 0,
          "H23-S1-08: RtlGet sees TpSet ticket (got=0x%llx)", (unsigned long long)got);
    memcpy(&teb_val, teb + wob_off, sizeof teb_val);
    CHECK(teb_val == t1, "H23-S1-08: TEB WorkingOnBehalfTicket == t1 (got=0x%llx)", (unsigned long long)teb_val);

    /* Direct guest TEB write -> RtlGet sees it immediately */
    memcpy(teb + wob_off, &t2, sizeof t2);
    got = 0;
    CHECK(pRtlGet(&got, NULL) == ST_OK && got == t2,
          "H23-S1-08: RtlGet sees direct TEB canary (got=0x%llx)", (unsigned long long)got);

    /* TpClear clears both RtlGet and TEB */
    CHECK(pTpClr(NULL) == ST_OK, "H23-S1-08: TpWorkOnBehalfClearTicket");
    got = 1;
    memcpy(&teb_val, teb + wob_off, sizeof teb_val);
    CHECK(pRtlGet(&got, NULL) == ST_OK && got == 0 && teb_val == 0,
          "H23-S1-08: TpClear zeroed RtlGet & TEB");

    /* RtlSet -> TEB -> RtlClear -> TEB */
    CHECK(pRtlSet(&t3) == ST_OK, "H23-S1-08: RtlSetThreadWorkOnBehalfTicket");
    memcpy(&teb_val, teb + wob_off, sizeof teb_val);
    CHECK(teb_val == t3, "H23-S1-08: RtlSet wrote live TEB");
    CHECK(pRtlClr() == ST_OK, "H23-S1-08: RtlClearThreadWorkOnBehalfTicket");
    memcpy(&teb_val, teb + wob_off, sizeof teb_val);
    CHECK(teb_val == 0, "H23-S1-08: RtlClear zeroed live TEB");
}

/* ============================================================================
 * H23-S1-09: AddScopedPolicyIDAce parity + ACL_REVISION3 in both ACE APIs
 * ============================================================================ */
typedef struct {
    LPCWSTR Name;
    WORD ValueType;
    WORD Reserved;
    DWORD Flags;
    DWORD ValueCount;
    union { void *p; } Values;
} CLAIM_V1_;

typedef struct {
    WORD Version;
    WORD Reserved;
    DWORD AttributeCount;
    CLAIM_V1_ *pAttributeV1;
} CLAIM_INFO_;

static void test_h23_s1_09_ace_parity(HMODULE kb)
{
    typedef BOOL (WINAPI *pScoped_t)(PACL, DWORD, DWORD, DWORD, PSID);
    typedef BOOL (WINAPI *pRes_t)(PACL, DWORD, DWORD, DWORD, PSID, const CLAIM_INFO_ *, PDWORD);
    pScoped_t pScoped = (pScoped_t)(void *)GetProcAddress(kb, "AddScopedPolicyIDAce");
    pRes_t    pRes    = (pRes_t)(void *)GetProcAddress(kb, "AddResourceAttributeAce");
    CHECK(pScoped && pRes, "H23-S1-09: resolve AddScopedPolicyIDAce & AddResourceAttributeAce");
    if (!pScoped || !pRes) return;

    BYTE world_sid[12]  = { 1, 1, 0, 0, 0, 0, 0, 1,  0, 0, 0, 0 }; /* S-1-1-0 */
    BYTE scoped_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 17, 1, 0, 0, 0 }; /* S-1-17-1 */

    BYTE acl_buf[512];
    PACL acl = (PACL)acl_buf;
    CHECK(InitializeAcl(acl, sizeof acl_buf, ACL_REVISION), "H23-S1-09: InitializeAcl");

    /* Non-S-1-17-* SID and non-zero AccessMask must fail with ERROR_INVALID_PARAMETER */
    CHECK(!pScoped(acl, ACL_REVISION, 0, 0, world_sid) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H23-S1-09: AddScopedPolicyIDAce rejects S-1-1-0 (gle=%lu)", GetLastError());
    CHECK(!pScoped(acl, ACL_REVISION, 0, GENERIC_READ, scoped_sid) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H23-S1-09: AddScopedPolicyIDAce rejects non-zero AccessMask (gle=%lu)", GetLastError());

    /* ACL_REVISION3 (3) must succeed in both AddScopedPolicyIDAce and AddResourceAttributeAce */
    CHECK(pScoped(acl, 3, 0, 0, scoped_sid),
          "H23-S1-09: AddScopedPolicyIDAce accepts ACL_REVISION3 (gle=%lu)", GetLastError());

    uint64_t val = 7;
    CLAIM_V1_ cv = { L"H23://Attr", 2 /* UINT64 */, 0, 0, 1, { &val } };
    CLAIM_INFO_ ci = { 1, 0, 1, &cv };
    DWORD rlen = 0;
    CHECK(pRes(acl, 3, 0, 0, world_sid, &ci, &rlen) && rlen > 0,
          "H23-S1-09: AddResourceAttributeAce accepts ACL_REVISION3 (gle=%lu rlen=%lu)", GetLastError(), (unsigned long)rlen);
}

/* ============================================================================
 * H23-S1-10: RtlSidHashLookup > 1024 SIDs & AppXUpdatePackageCapabilities > 4096 caps
 * ============================================================================ */
typedef struct {
    ULONG SidCount;
    SID_AND_ATTRIBUTES *SidAttr;
    ULONG_PTR Hash[32];
} SID_HASH_;

static void test_h23_s1_10_no_caps(HMODULE nt, HMODULE kb)
{
    typedef NTSTATUS_ (WINAPI *pHashInit_t)(SID_AND_ATTRIBUTES *, ULONG, SID_HASH_ *);
    typedef const SID_AND_ATTRIBUTES * (WINAPI *pHashFind_t)(const SID_HASH_ *, const void *);
    pHashInit_t pInit = (pHashInit_t)(void *)GetProcAddress(nt, "RtlSidHashInitialize");
    pHashFind_t pFind = (pHashFind_t)(void *)GetProcAddress(nt, "RtlSidHashLookup");
    CHECK(pInit && pFind, "H23-S1-10: resolve RtlSidHash*");
    if (pInit && pFind) {
        const ULONG N = 1100u;
        const ULONG TARGET_IDX = 1050u;
        SID_AND_ATTRIBUTES *arr = (SID_AND_ATTRIBUTES *)calloc(N, sizeof(*arr));
        BYTE (*sids)[12] = (BYTE (*)[12])calloc(N, 12);
        CHECK(arr && sids, "H23-S1-10: alloc 1100 SIDs");
        if (arr && sids) {
            for (ULONG i = 0; i < N; i++) {
                sids[i][0] = 1; sids[i][1] = 1; sids[i][7] = 5;
                memcpy(&sids[i][8], &i, 4);
                arr[i].Sid = sids[i];
                arr[i].Attributes = 0;
            }
            SID_HASH_ h;
            memset(&h, 0, sizeof h);
            CHECK(pInit(arr, N, &h) == ST_OK, "H23-S1-10: RtlSidHashInitialize(1100)");
            const SID_AND_ATTRIBUTES *found = pFind(&h, sids[TARGET_IDX]);
            CHECK(found == &arr[TARGET_IDX], "H23-S1-10: RtlSidHashLookup found idx=1050 (>1024)");
        }
        free(sids);
        free(arr);
    }

    typedef HRESULT (WINAPI *pAppxCap_t)(const WCHAR *, UINT32, void *, UINT32, void *);
    pAppxCap_t pAppxCap = (pAppxCap_t)(void *)GetProcAddress(kb, "AppXUpdatePackageCapabilities");
    if (pAppxCap) {
        const UINT32 CAP_N = 4100u;
        void **caps = (void **)calloc(CAP_N, sizeof(void *));
        CHECK(caps != NULL, "H23-S1-10: alloc 4100 cap ptrs");
        if (caps) {
            HRESULT hr = pAppxCap(L"NonExistentPkg_H23_S1_10", CAP_N, caps, 0, NULL);
            CHECK(hr != E_INVALIDARG, "H23-S1-10: AppXUpdatePackageCapabilities(4100) not capped at 4096 (hr=0x%lx)", (unsigned long)hr);
            free(caps);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--pty-child") == 0) {
        WCHAR msg[6] = { L'A', L'B', 0, L'Z', L'Q', L'\n' };
        DWORD wn = 0;
        WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), msg, 6, &wn, NULL);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && kb, "resolve ntdll & kernelbase");
    if (nt && kb) {
        test_h23_s1_01_ldr_unmapped_name(nt);
        test_h23_s1_03_console_nul();
        test_h23_s1_05_alpc_cl(nt);
        test_h23_s1_06_ioring_refs(kb);
        test_h23_s1_07_probe_before_handle(nt);
        test_h23_s1_08_wob_ticket(nt);
        test_h23_s1_09_ace_parity(kb);
        test_h23_s1_10_no_caps(nt, kb);
    }

    printf("test_h23_s1_core_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H23_S1_CORE_1440 OK\n");
    return g_fail ? 1 : 0;
}
