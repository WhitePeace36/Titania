/* Topic 455 regression tests:
 *  Part A (scan-sys-nt):
 *   - H1: Hardware __fastfail (int 0x29) reports full 32-bit 0xC0000409 to parent GetExitCodeProcess
 *   - H2/H3: Nt* handle/type/access validation BEFORE probing optional Timeout / output buffers
 *   - M1-M4/L2: File/Thread/Key/Token/Security/APC/Job/Transacted handle-before-probe, no IOSB clobber,
 *               pseudo-handle/wrong-type NTSTATUS parity, std-handle rejection on NtQuery*File
 *   - H4/H5/H6/M5/M6/M7/L1: VirtualQuery MEM_FREE coalescing, hidden TABLE_PAGE (0x7FFE1000),
 *               NtProtectVirtualMemory rejecting hidden/free/uncommitted/cross-region ranges,
 *               cross-process NtProtectVirtualMemory STATUS_NOT_COMMITTED, NtFreeVirtualMemory writeback,
 *               i386 non-LAA >2 GiB VirtualQuery rejection
 *  Part B (scan-sys-loader):
 *   - H1: Per-DLL export isolation (DllRegisterServer/DllGetClassObject/DllGetVersion), clean base EATs,
 *         no spurious GetModuleHandle auto-load of satellites (+ M3 msvcrt auto-load & path gate)
 *   - H2: netprofm.dll registration + 15 non-base PE EAT missing exports
 *   - H3: RtlFindExportedRoutineByName Wine-name hiding + LastError preservation + LdrGetDllHandleEx refcount/flags
 *   - H4/M4/M5/L1/L3: API-set v6 schema & routing fixes, ext-ms-onecore-*, ApiSetQueryApiSetPresenceEx probes
 *   - M2: LoadLibraryExW("kernelbase.dll", ..., LOAD_LIBRARY_AS_DATAFILE)
 *   - H5: On-disk system32 / system32\wbem stub PE existence
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG s455_av_armed;
static volatile DWORD s455_av_code;
static jmp_buf s455_av_jb;
static LONG CALLBACK s455_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!s455_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    s455_av_armed = 0;
    s455_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(s455_av_jb, 1);
}

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); fails++; } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { printf("FAIL %s:%d: %s == 0x%llx, want 0x%llx\n", __FILE__, __LINE__, #a, _a, _b); fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR_;
typedef struct { LONG Status; ULONG_PTR Information; } IOSB_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService;
} OA_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_CONFLICTING_ADDRS    ((NTSTATUS)0xC0000018)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define ST_NOT_COMMITTED        ((NTSTATUS)0xC000002D)
#define ST_INVALID_PAGE_PROT    ((NTSTATUS)0xC0000045)

static void init_us(USTR_ *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = buf;
}

static const IMAGE_EXPORT_DIRECTORY *module_eat(HMODULE mod)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    return (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
}

static void *eat_find(HMODULE mod, const char *want)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_EXPORT_DIRECTORY *ed = module_eat(mod);
    if (!ed || !ed->NumberOfNames) return NULL;
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    LONG lo = 0, hi = (LONG)ed->NumberOfNames - 1;
    while (lo <= hi) {
        LONG mid = (lo + hi) / 2;
        int c = strcmp(want, (const char *)(base + names[mid]));
        if (!c) return (void *)(base + funcs[ords[mid]]);
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return NULL;
}

/* ---- H1: hardware __fastfail exit code 0xC0000409 ---- */
static void test_fastfail_exit_code(const char *exe)
{
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" --fastfail", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        CHECK_EQ(WaitForSingleObject(pi.hProcess, 10000), WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code));
        CHECK_EQ(code, 0xC0000409u);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

/* ---- H2/H3/M1-M4/L2: Nt* handle-before-probe & pseudo-handle parity ---- */
static void test_nt_precedence_and_handles(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    void *badp = (void *)(uintptr_t)0x100;
    HANDLE badh = (HANDLE)(uintptr_t)0xdead0;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;

    /* H2: ntdll_obj siblings */
    typedef NTSTATUS (WINAPI *ev_op_t)(HANDLE, LONG *);
    typedef NTSTATUS (WINAPI *q_ev_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *rel_sem_t)(HANDLE, LONG, LONG *);
    typedef NTSTATUS (WINAPI *q_dir_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *q_sym_t)(HANDLE, USTR_ *, ULONG *);
    ev_op_t pSetEv = (ev_op_t)(void *)GetProcAddress(nt, "NtSetEvent");
    ev_op_t pResEv = (ev_op_t)(void *)GetProcAddress(nt, "NtResetEvent");
    ev_op_t pPulEv = (ev_op_t)(void *)GetProcAddress(nt, "NtPulseEvent");
    q_ev_t  pQEv   = (q_ev_t)(void *)GetProcAddress(nt, "NtQueryEvent");
    ev_op_t pRelMu = (ev_op_t)(void *)GetProcAddress(nt, "NtReleaseMutant");
    q_ev_t  pQMu   = (q_ev_t)(void *)GetProcAddress(nt, "NtQueryMutant");
    rel_sem_t pRelSem = (rel_sem_t)(void *)GetProcAddress(nt, "NtReleaseSemaphore");
    q_ev_t  pQSem  = (q_ev_t)(void *)GetProcAddress(nt, "NtQuerySemaphore");
    q_dir_t pQDir  = (q_dir_t)(void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    q_sym_t pQSym  = (q_sym_t)(void *)GetProcAddress(nt, "NtQuerySymbolicLinkObject");

    CHECK(pSetEv && pResEv && pPulEv && pQEv && pRelMu && pQMu && pRelSem && pQSem && pQDir && pQSym);
    /* Group A (Windows 10/11 probe-before-handle precedence, Topic 496): bad user pointers return
     * STATUS_ACCESS_VIOLATION before ObReferenceObjectByHandle; valid pointers return handle errors. */
    BYTE qok[64] = { 0 };
    ULONG qctx = 0, qrl = 0;
    WCHAR qsym_buf[16] = { 0 };
    USTR_ qsym = { 0, sizeof qsym_buf, qsym_buf };
    CHECK_EQ(pSetEv(badh, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSetEv(selfp, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSetEv(badh, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pSetEv(selfp, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pResEv(badh, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pPulEv(selfp, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQEv(badh, 0, badp, 8, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQEv(selfp, 0, badp, 8, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQEv(badh, 0, qok, 8, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQEv(selfp, 0, qok, 8, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRelMu(badh, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRelMu(selfp, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRelMu(badh, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQMu(badh, 0, badp, 8, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQMu(badh, 0, qok, 8, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRelSem(badh, 1, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRelSem(selfp, 1, (LONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRelSem(badh, 1, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQSem(badh, 0, badp, 8, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQSem(badh, 0, qok, 8, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQDir(badh, badp, 64, TRUE, TRUE, (ULONG *)badp, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQDir(badh, qok, 64, TRUE, TRUE, &qctx, &qrl), ST_INVALID_HANDLE);
    CHECK_EQ(pQSym(badh, (USTR_ *)badp, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQSym(badh, &qsym, &qrl), ST_INVALID_HANDLE);

    /* H3: NtWaitForMultipleObjects probes first (Group A); the IOCP calls check the handle first, as Windows
     * (topic 536, tests/arc_ntremoveio_536.c: ARC Raiders probes NtRemoveIoCompletion(-1) with bad pointers) */
    typedef NTSTATUS (WINAPI *rm_iocp_t)(HANDLE, ULONG_PTR *, void **, IOSB_ *, LONGLONG *);
    typedef NTSTATUS (WINAPI *rm_iocpex_t)(HANDLE, void *, ULONG, ULONG *, LONGLONG *, BOOLEAN);
    typedef NTSTATUS (WINAPI *q_iocp_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *wait_m_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LONGLONG *);
    rm_iocp_t   pRmIocp   = (rm_iocp_t)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    rm_iocpex_t pRmIocpEx = (rm_iocpex_t)(void *)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    q_iocp_t    pQIocp    = (q_iocp_t)(void *)GetProcAddress(nt, "NtQueryIoCompletion");
    wait_m_t    pWaitM    = (wait_m_t)(void *)GetProcAddress(nt, "NtWaitForMultipleObjects");
    CHECK(pRmIocp && pRmIocpEx && pQIocp && pWaitM);
    ULONG_PTR ckey = 0; void *cctx = NULL; IOSB_ ciosb = { 0, 0 }; ULONG cwr = 0;
    CHECK_EQ(pRmIocp(badh, (ULONG_PTR *)badp, (void **)badp, (IOSB_ *)badp, (LONGLONG *)badp), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(selfp, (ULONG_PTR *)badp, (void **)badp, (IOSB_ *)badp, (LONGLONG *)badp), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocp(badh, &ckey, &cctx, &ciosb, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(selfp, &ckey, &cctx, &ciosb, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocpEx(badh, badp, 1, (ULONG *)badp, (LONGLONG *)badp, FALSE), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(selfp, badp, 1, (ULONG *)badp, (LONGLONG *)badp, FALSE), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocpEx(badh, qok, 1, &cwr, NULL, FALSE), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(selfp, qok, 1, &cwr, NULL, FALSE), ST_OBJECT_TYPE_MISMATCH);
    /* Win11 26100: class and length, then the buffer probes, then the handle (NT probes before
     * ObReferenceObjectByHandle; Wave 935 2f749d28, tests/wave_935.c) */
    CHECK_EQ(pQIocp(badh, 0, badp, 4, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQIocp(badh, 0, qok, 4, &qrl), ST_INVALID_HANDLE);
    CHECK_EQ(pWaitM(1, &badh, 0, FALSE, (const LONGLONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWaitM(1, &badh, 0, FALSE, NULL), ST_INVALID_HANDLE);

    /* M2 + L2: file information calls check class and length, then probe the IOSB and buffer, before the handle (golden
     * p7.ntinfo.qif/sif.*.bogus_h_wlen: the length before the handle; Windows' NtQueryInformationFile probes in that same
     * block; Titania since 8dcde694); untouched IOSB on handle error, std handle rejected */
    typedef NTSTATUS (WINAPI *qif_t)(HANDLE, IOSB_ *, void *, ULONG, int);
    typedef NTSTATUS (WINAPI *qdf_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, BOOLEAN, USTR_ *, BOOLEAN);
    qif_t pQif  = (qif_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    qif_t pSif  = (qif_t)(void *)GetProcAddress(nt, "NtSetInformationFile");
    qif_t pQvif = (qif_t)(void *)GetProcAddress(nt, "NtQueryVolumeInformationFile");
    qdf_t pQdf  = (qdf_t)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
    CHECK(pQif && pSif && pQvif && pQdf);
    CHECK_EQ(pQif(badh, (IOSB_ *)badp, badp, 32, 5), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSif(badh, (IOSB_ *)badp, badp, 8, 14), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQvif(badh, (IOSB_ *)badp, badp, 8, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQdf(badh, NULL, NULL, NULL, (IOSB_ *)badp, badp, 64, 1, TRUE, NULL, TRUE), ST_INVALID_HANDLE);
    IOSB_ sentinel = { (LONG)0x11223344, (ULONG_PTR)0x55667788 };
    BYTE fbuf[64];
    CHECK_EQ(pQif(badh, &sentinel, fbuf, sizeof fbuf, 5), ST_INVALID_HANDLE);
    CHECK(sentinel.Status == (LONG)0x11223344 && sentinel.Information == (ULONG_PTR)0x55667788);
    CHECK_EQ(pQif((HANDLE)(INT_PTR)-11, &sentinel, fbuf, sizeof fbuf, 5), ST_INVALID_HANDLE);
    CHECK_EQ(pQvif((HANDLE)(INT_PTR)-11, &sentinel, fbuf, sizeof fbuf, 4), ST_INVALID_HANDLE);

    /* M1 + M3: Thread / Key / VM / Token / Security (Group A: probe-before-handle) */
    typedef NTSTATUS (WINAPI *qit_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *qvk_t)(HANDLE, USTR_ *, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *rvm_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *qtok_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *qsec_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
    qit_t  pQit  = (qit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    qvk_t  pQvk  = (qvk_t)(void *)GetProcAddress(nt, "NtQueryValueKey");
    rvm_t  pRvm  = (rvm_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    qtok_t pQtok = (qtok_t)(void *)GetProcAddress(nt, "NtQueryInformationToken");
    qsec_t pQsec = (qsec_t)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    CHECK(pQit && pQvk && pRvm && pQtok && pQsec);
    CHECK_EQ(pQit(badh, 0, badp, 48, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQit(badh, 0, qok, sizeof(void *) == 8 ? 48 : 28, &qrl), ST_INVALID_HANDLE);   /* THREAD_BASIC_INFORMATION's size */
    CHECK_EQ(pQvk(badh, (USTR_ *)badp, 2, badp, 16, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQvk(badh, NULL, 2, qok, 16, &qrl), ST_INVALID_HANDLE);
    CHECK_EQ(pRvm(badh, &fbuf, fbuf, 4, (SIZE_T *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRvm(badh, &fbuf, fbuf, 4, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQtok(badh, 1, badp, 16, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQtok(selfp, 1, badp, 16, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQtok(badh, 1, qok, 16, &qrl), ST_INVALID_HANDLE);
    CHECK_EQ(pQtok(selfp, 1, qok, 16, &qrl), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pQsec(badh, 1, badp, 16, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQsec(badh, 1, qok, 16, &qrl), ST_INVALID_HANDLE);

    /* M4: NtQueueApcThreadEx(2), NtSetInformationJobObject(class 7), NtOpenKeyTransacted */
    typedef NTSTATUS (WINAPI *alloc_res_t)(HANDLE *, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qapc_ex_t)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS (WINAPI *qapc_ex2_t)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS (WINAPI *set_job_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *open_ktx_t)(HANDLE *, ACCESS_MASK, OA_ *, HANDLE);
    alloc_res_t pAllocRes = (alloc_res_t)(void *)GetProcAddress(nt, "NtAllocateReserveObject");
    qapc_ex_t   pQApcEx   = (qapc_ex_t)(void *)GetProcAddress(nt, "NtQueueApcThreadEx");
    qapc_ex2_t  pQApcEx2  = (qapc_ex2_t)(void *)GetProcAddress(nt, "NtQueueApcThreadEx2");
    set_job_t   pSetJob   = (set_job_t)(void *)GetProcAddress(nt, "NtSetInformationJobObject");
    open_ktx_t  pOpenKtx  = (open_ktx_t)(void *)GetProcAddress(nt, "NtOpenKeyTransacted");
    CHECK(pAllocRes && pQApcEx && pQApcEx2 && pSetJob && pOpenKtx);
    HANDLE cur_th = (HANDLE)(INT_PTR)-2;
    CHECK_EQ(pQApcEx(cur_th, selfp, (void *)&test_nt_precedence_and_handles, 0, 0, 0), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pQApcEx(cur_th, badh, (void *)&test_nt_precedence_and_handles, 0, 0, 0), ST_INVALID_HANDLE);
    CHECK_EQ(pQApcEx2(cur_th, selfp, 0, (void *)&test_nt_precedence_and_handles, 0, 0, 0), ST_OBJECT_TYPE_MISMATCH);
    HANDLE res_apc = NULL;
    if (pAllocRes(&res_apc, NULL, 0 /* UserApc */) == ST_SUCCESS && res_apc) {
        CHECK_EQ(pQApcEx(cur_th, res_apc, (void *)&SleepEx, 0, 0, 0), ST_SUCCESS);
        CloseHandle(res_apc);
    }
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL);
    if (job) {
        struct { ULONG_PTR Key; HANDLE Port; } acp = { 1, selfp };
        CHECK_EQ(pSetJob(job, 7, &acp, sizeof acp), ST_OBJECT_TYPE_MISMATCH);
        acp.Port = badh;
        CHECK_EQ(pSetJob(job, 7, &acp, sizeof acp), ST_INVALID_HANDLE);
        CloseHandle(job);
    }
    HANDLE kh = NULL;
    WCHAR kpath[] = L"\\Registry\\Machine\\Software";
    USTR_ kus; init_us(&kus, kpath);
    OA_ koa = { sizeof koa, NULL, &kus, 0x40, NULL, NULL };
    CHECK_EQ(pOpenKtx(&kh, KEY_READ, &koa, selfp), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pOpenKtx(&kh, KEY_READ, &koa, badh), ST_INVALID_HANDLE);
}

/* ---- H4/H5/H6/M5/M6/M7/L1: VM parity ---- */
static void test_vm_parity(const char *exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *npvm_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nfvm_t)(HANDLE, void **, SIZE_T *, ULONG);
    npvm_t pNpvm = (npvm_t)(void *)GetProcAddress(nt, "NtProtectVirtualMemory");
    nfvm_t pNfvm = (nfvm_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    CHECK(pNpvm && pNfvm);

    /* M5 + H6: TABLE_PAGE at 0x7FFE1000 is hidden as MEM_FREE on x64 and NtProtectVirtualMemory rejects it;
     * on i386 non-LAA, user space ends at 2 GiB (0x7FFEFFFF): NtProtectVirtualMemory rejects what is above, VirtualQuery
     * shows it as reserved (Win11 26100, q1440.vm.nolaa.VirtualQuery.80000000). */
    MEMORY_BASIC_INFORMATION mbi;
#ifdef _WIN64
    if (VirtualQuery((void *)(uintptr_t)0x7FFE1000u, &mbi, sizeof mbi) == sizeof mbi) {
        CHECK_EQ(mbi.State, MEM_FREE);
    }
    void *tp = (void *)(uintptr_t)0x7FFE1000u;
    SIZE_T tsz = 0x1000;
    ULONG oldp = 0;
    CHECK_EQ(pNpvm(GetCurrentProcess(), &tp, &tsz, PAGE_READWRITE, &oldp), ST_CONFLICTING_ADDRS);
#else
    SetLastError(0);
    CHECK_EQ(VirtualQuery((void *)(uintptr_t)0x80000000u, &mbi, sizeof mbi), sizeof mbi);
    CHECK_EQ(GetLastError(), 0u);
    void *hi = (void *)(uintptr_t)0x80000000u;
    SIZE_T hisz = 0x1000;
    ULONG oldp = 0;
    /* Win11 26100, sweep111_win26100_x86.tsv: q1440.vm.nolaa.NtProtectVirtualMemory.80000000.1000 OK 0xC0000045 old=1 */
    CHECK_EQ(pNpvm(GetCurrentProcess(), &hi, &hisz, PAGE_READWRITE, &oldp), ST_INVALID_PAGE_PROT);
    CHECK_EQ(oldp, 1u);
#endif

    /* H4/H5: VirtualQuery walk must never return two consecutive MEM_FREE regions */
    uintptr_t at = 0x10000;
    DWORD prev_state = 0;
    int consec_free = 0;
    int steps = 0;
    while (steps < 200000) {
        if (!VirtualQuery((void *)at, &mbi, sizeof mbi) || !mbi.RegionSize) break;
        if (mbi.State == MEM_FREE && prev_state == MEM_FREE) consec_free++;
        prev_state = mbi.State;
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= at) break;
        at = next;
        steps++;
    }
    CHECK_EQ(consec_free, 0);

#ifndef _WIN64
    /* M7: i386 non-LAA VirtualQuery above 2 GiB: one reserved region up to FFFF0000 (rows as above, .80010000, .FFFE0000) */
    static const uintptr_t above[] = { 0x80000000u, 0xF7000000u };
    for (int i = 0; i < 2; i++) {
        memset(&mbi, 0xCC, sizeof mbi);
        SetLastError(0);
        CHECK(VirtualQuery((void *)above[i], &mbi, sizeof mbi) == sizeof mbi && GetLastError() == 0);
        CHECK(mbi.BaseAddress == (void *)above[i] && mbi.AllocationBase == (void *)(uintptr_t)0x7FFF0000u);
        CHECK_EQ(mbi.AllocationProtect, PAGE_READONLY);
        CHECK_EQ(mbi.RegionSize, 0xFFFF0000u - above[i]);
        CHECK_EQ(mbi.State, MEM_RESERVE);
        CHECK_EQ(mbi.Protect, 0u);
        CHECK_EQ(mbi.Type, MEM_PRIVATE);
    }
#endif

    /* L1: NtProtectVirtualMemory validates ProcessHandle before protection flags */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (mem) {
        void *pb = mem; SIZE_T ps = 0x1000;
        CHECK_EQ(pNpvm((HANDLE)(uintptr_t)0xdead0, &pb, &ps, 0x12345678u, &oldp), ST_INVALID_HANDLE);

        /* L1: NtFreeVirtualMemory writes back aligned BaseAddress and RegionSize */
        void *fb = mem + 0x1234;
        SIZE_T fs = 0x100;
        CHECK_EQ(pNfvm(GetCurrentProcess(), &fb, &fs, MEM_DECOMMIT), ST_SUCCESS);
        CHECK(fb == mem + 0x1000 && fs == 0x1000);

        /* Verify decommitted page rejects NtProtectVirtualMemory with STATUS_NOT_COMMITTED */
        pb = mem + 0x1000; ps = 0x1000;
        CHECK_EQ(pNpvm(GetCurrentProcess(), &pb, &ps, PAGE_READONLY, &oldp), ST_NOT_COMMITTED);

        fb = mem; fs = 0;
        CHECK_EQ(pNfvm(GetCurrentProcess(), &fb, &fs, MEM_RELEASE), ST_SUCCESS);
        CHECK(fb == mem && fs == 0x20000);
    }

    /* M6: Cross-process NtProtectVirtualMemory preserves STATUS_NOT_COMMITTED (0xC000002D) */
    HANDLE rpipe = NULL, wpipe = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    CHECK(CreatePipe(&rpipe, &wpipe, &sa, 0));
    if (rpipe && wpipe) {
        SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wpipe;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" --vmchild", exe);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wpipe);
        CHECK(ok);
        if (ok) {
            char line[64] = "";
            DWORD got = 0;
            CHECK(ReadFile(rpipe, line, sizeof line - 1, &got, NULL) && got > 0);
            line[got] = 0;
            uintptr_t raddr = (uintptr_t)strtoull(line, NULL, 16);
            CHECK(raddr != 0);
            if (raddr) {
                void *rb = (void *)raddr;
                SIZE_T rsz = 0x1000;
                ULONG rold = 0;
                CHECK_EQ(pNpvm(pi.hProcess, &rb, &rsz, PAGE_READWRITE, &rold), ST_NOT_COMMITTED);
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        CloseHandle(rpipe);
    }
}

/* ---- Loader H1-H5, M1-M5, L1, L3 ---- */
static void test_loader_parity(void)
{
    /* H1 + M3: No spurious GetModuleHandle auto-load of satellites, msvcrt auto-loads, bad path rejected */
    CHECK(GetModuleHandleA("amsi.dll") == NULL);
    CHECK(GetModuleHandleA("apphelp.dll") == NULL);
    CHECK(GetModuleHandleA("softpub.dll") == NULL);
    CHECK(GetModuleHandleA("C:\\bogus_nonexistent_dir_455\\kernel32.dll") == NULL);
    CHECK(GetModuleHandleA("msvcrt.dll") != NULL);

    /* H1: Per-DLL export isolation (DllRegisterServer/DllGetClassObject/DllGetVersion never leak across DLLs) */
    HMODULE ver = LoadLibraryA("version.dll");
    CHECK(ver != NULL);
    if (ver) {
        CHECK(GetProcAddress(ver, "DllRegisterServer") == NULL);
        CHECK(GetProcAddress(ver, "DllUnregisterServer") == NULL);
        CHECK(GetProcAddress(ver, "DllGetVersion") == NULL);
        FreeLibrary(ver);
    }
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL);
    if (cc) {
        CHECK(GetProcAddress(cc, "DllGetClassObject") == NULL);
        CHECK(GetProcAddress(cc, "DllRegisterServer") == NULL);
        CHECK(eat_find(cc, "StrChrW") != NULL);
        CHECK(eat_find(cc, "StrToIntW") != NULL);
        FreeLibrary(cc);
    }

    /* H1: Clean base-DLL PE EATs (user32/ntdll no longer dump thousands of foreign group exports) */
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL);
    if (u32) {
        const IMAGE_EXPORT_DIRECTORY *ed = module_eat(u32);
        CHECK(ed != NULL && ed->NumberOfNames < 1500);
        CHECK(GetProcAddress(u32, "GdiplusStartup") == NULL);
        CHECK(GetProcAddress(u32, "DllGetClassObject") == NULL);
        FreeLibrary(u32);
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const IMAGE_EXPORT_DIRECTORY *nted = module_eat(nt);
    /* Win11 26100's ntdll exports about 2600 names (all of them since dbcdfe89: 2612 x64, 2640 i386). Bug (topic 579):
     * every msvcrt name stood in ntdll's table, about 1500 more than its C-runtime subset */
    CHECK(nted != NULL && nted->NumberOfNames < 3000);
    CHECK(GetProcAddress(nt, "fopen") == NULL);            /* msvcrt's, not ntdll's */
    CHECK(GetProcAddress(nt, "_beginthreadex") == NULL);
    CHECK(eat_find(nt, "_mbslen") == NULL);
    CHECK(GetProcAddress(nt, "memcpy") != NULL);           /* ntdll's C-runtime subset stays */
    CHECK(GetProcAddress(nt, "_vsnprintf") != NULL);
    CHECK(eat_find(nt, "_wcsicmp") != NULL);
    /* setjmp/longjmp are ntdll exports on x64 only (ntdll.spec: -arch=!i386); bug: i386 took msvcrt's */
#ifdef _WIN64
    CHECK(eat_find(nt, "longjmp") != NULL && GetProcAddress(nt, "_setjmp") != NULL);
#else
    CHECK(eat_find(nt, "longjmp") == NULL && eat_find(nt, "_setjmp") == NULL);
    CHECK(GetProcAddress(nt, "longjmp") == NULL && GetProcAddress(nt, "_setjmp") == NULL && GetProcAddress(nt, "_setjmpex") == NULL);
#endif
    CHECK(GetProcAddress(nt, "CertOpenStore") == NULL);
    CHECK(GetProcAddress(nt, "CreateFileW") == NULL);

    /* H2: netprofm.dll registered & loadable + non-base PE EATs populated */
    HMODULE npm = LoadLibraryA("netprofm.dll");
    CHECK(npm != NULL);
    if (npm) {
        CHECK(eat_find(npm, "DllGetClassObject") != NULL);
        FreeLibrary(npm);
    }
    static const struct { const char *dll, *sym; } h2_checks[] = {
        { "gdi32.dll",    "ScriptItemize" },
        { "gdi32.dll",    "ScriptShape" },
        { "ncrypt.dll",   "BCryptGenRandom" },
        { "wsock32.dll",  "AcceptEx" },
        { "wsock32.dll",  "TransmitFile" },
        { "shcore.dll",   "IsOS" },
        { "shcore.dll",   "GetCurrentProcessExplicitAppUserModelID" },
        { "shell32.dll",  "GUIDFromStringW" },
        { "shell32.dll",  "SHAllocShared" },
        { "advapi32.dll", "GetUserNameW" },
        { "advapi32.dll", "AllocateLocallyUniqueId" },
        { "d3d10_1.dll",  "D3D10GetInputSignatureBlob" },
        { "netapi32.dll", "DsRoleGetPrimaryDomainInformation" },
        { "oleaut32.dll", "GetErrorInfo" },
        { "oleaut32.dll", "SetErrorInfo" },
        { "ole32.dll",    "CreateErrorInfo" },
        { "combase.dll",  "CreateErrorInfo" },
        { "mf.dll",       "MFCreateSourceResolver" },
        { "msftedit.dll", "RichEdit10ANSIWndProc" },
    };
    for (size_t i = 0; i < sizeof h2_checks / sizeof h2_checks[0]; i++) {
        HMODULE m = LoadLibraryA(h2_checks[i].dll);
        CHECK(m != NULL);
        if (m) {
            void *p = eat_find(m, h2_checks[i].sym);
            CHECK(p != NULL);
            FreeLibrary(m);
        }
    }

    /* H3: RtlFindExportedRoutineByName Wine-name hiding + LastError + LdrGetDllHandleEx */
    typedef void *(WINAPI *rfer_t)(HMODULE, const char *);
    typedef NTSTATUS (WINAPI *ldr_gex_t)(ULONG, const WCHAR *, ULONG *, const USTR_ *, HMODULE *);
    typedef NTSTATUS (WINAPI *ldr_g_t)(const WCHAR *, ULONG *, const USTR_ *, HMODULE *);
    typedef NTSTATUS (WINAPI *ldr_un_t)(HMODULE);
    rfer_t    pRfer   = (rfer_t)(void *)GetProcAddress(nt, "RtlFindExportedRoutineByName");
    ldr_gex_t pLdrGex = (ldr_gex_t)(void *)GetProcAddress(nt, "LdrGetDllHandleEx");
    ldr_g_t   pLdrG   = (ldr_g_t)(void *)GetProcAddress(nt, "LdrGetDllHandle");
    ldr_un_t  pLdrUn  = (ldr_un_t)(void *)GetProcAddress(nt, "LdrUnloadDll");
    CHECK(pRfer && pLdrGex && pLdrG && pLdrUn);
    HMODULE ogl_r = LoadLibraryA("opengl32.dll");
    CHECK(ogl_r != NULL);
    SetLastError(0x13572468u);
    CHECK(pRfer(ogl_r, "wglWineExportDmaBufWINE") == NULL);
    CHECK(pRfer(nt, "__wine_get_unix_env") != NULL);
    CHECK(pRfer(nt, "__wine_dbg_output") != NULL);
    CHECK(pRfer(nt, "__wine_dbg_write") != NULL);
    CHECK(pRfer(nt, "__wine_unix_call") != NULL);
    CHECK(pRfer(nt, "__wine_unix_call_dispatcher") != NULL);
    if (ogl_r) FreeLibrary(ogl_r);
    CHECK(pRfer(nt, "wine_get_version") != NULL);
    CHECK(pRfer(GetModuleHandleA("kernel32.dll"), "wine_get_unix_file_name") != NULL);
    CHECK(pRfer(nt, "NtClose") != NULL);
    CHECK_EQ(GetLastError(), 0x13572468u);
    WCHAR wk32[] = L"kernel32.dll";
    USTR_ usk32; init_us(&usk32, wk32);
    HMODULE hm = NULL;
    CHECK_EQ(pLdrGex(3, NULL, NULL, &usk32, &hm), ST_INVALID_PARAMETER);
    SetLastError(0x24681357u);
    CHECK_EQ(pLdrGex(0, NULL, NULL, &usk32, &hm), ST_SUCCESS);
    CHECK(hm == GetModuleHandleA("kernel32.dll"));
    CHECK_EQ(GetLastError(), 0x24681357u);
    CHECK_EQ(pLdrUn(hm), ST_SUCCESS);
    CHECK_EQ(pLdrG(NULL, NULL, &usk32, &hm), ST_SUCCESS);
    CHECK_EQ(GetLastError(), 0x24681357u);

    /* H4 + M4: API-set misrouting fixes + ext-ms-onecore-* */
    static const struct { const char *apiset, *host; } h4_checks[] = {
        { "api-ms-win-security-activedirectoryclient-l1-1-0.dll", "kernelbase.dll" },   /* Win11 26100 schema v6 (f0be6856) */
        { "ext-ms-win-wer-reporting-l1-1-0.dll",                  "wer.dll" },
        { "api-ms-win-eventing-tdh-l1-1-0.dll",                   "tdh.dll" },
        { "api-ms-win-core-multipleproviderrouter-l1-1-0.dll",    "mpr.dll" },
        { "api-ms-win-gaming-tcui-l1-1-0.dll",                    "gamingtcui.dll" },
        { "api-ms-win-core-biplmapi-l1-1-0.dll",                  "twinapi.appcore.dll" },
        { "api-ms-win-dx-d3dkmt-l1-1-0.dll",                      "gdi32.dll" },
        { "api-ms-win-dwmapi-l1-1-0.dll",                         "dwmapi.dll" },
        { "api-ms-win-core-marshal-l1-1-0.dll",                   "combase.dll" },
        { "ext-ms-win-gdi-gdiplus-l1-1-0.dll",                    "gdiplus.dll" },
        { "ext-ms-win-shell-shdocvw-l1-1-0.dll",                  "shdocvw.dll" },
        { "ext-ms-onecore-dcomp-l1-1-0.dll",                      "dcomp.dll" },
    };
    for (size_t i = 0; i < sizeof h4_checks / sizeof h4_checks[0]; i++) {
        HMODULE a = LoadLibraryA(h4_checks[i].apiset);
        HMODULE b = GetModuleHandleA(h4_checks[i].host);
        CHECK(a != NULL && b != NULL && a == b);
        if (a) FreeLibrary(a);
    }

    /* M5 + L3: ApiSetQueryApiSetPresenceEx schema accuracy & guest pointer probes */
    typedef NTSTATUS (WINAPI *pres_ex_t)(const USTR_ *, BOOLEAN *, BOOLEAN *);
    pres_ex_t pPresEx = (pres_ex_t)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    CHECK(pPresEx != NULL);
    if (pPresEx) {
        BOOLEAN ins = 7, pres = 7;
        WCHAR wbog[] = L"ext-ms-win-bogus-nonexistent-l1-1-0";
        USTR_ ubog; init_us(&ubog, wbog);
        CHECK_EQ(pPresEx(&ubog, &ins, &pres), ST_SUCCESS);
        CHECK(ins == FALSE && pres == FALSE);

        WCHAR wfut[] = L"api-ms-win-bogus-future-l1-1-0";
        USTR_ ufut; init_us(&ufut, wfut);
        ins = 7; pres = 7;
        CHECK_EQ(pPresEx(&ufut, &ins, &pres), ST_SUCCESS);
        CHECK(ins == FALSE && pres == FALSE);

        USTR_ uodd = { 3, 4, wbog };
        CHECK_EQ(pPresEx(&uodd, &ins, &pres), ST_INVALID_PARAMETER);
        /* Win11 26100 (eaca6f3e1 / wave_1181): user-mode ntdll!ApiSetQueryApiSetPresenceEx raises AV on bogus pointers */
        void *avh = AddVectoredExceptionHandler(1, s455_av_veh);
        s455_av_code = 0;
        if (setjmp(s455_av_jb) == 0) { s455_av_armed = 1; (void)pPresEx((const USTR_ *)(uintptr_t)0x100, &ins, &pres); s455_av_armed = 0; }
        CHECK_EQ(s455_av_code, EXCEPTION_ACCESS_VIOLATION);
        s455_av_code = 0;
        if (setjmp(s455_av_jb) == 0) { s455_av_armed = 1; (void)pPresEx(&ubog, (BOOLEAN *)(uintptr_t)0x100, &pres); s455_av_armed = 0; }
        CHECK_EQ(s455_av_code, EXCEPTION_ACCESS_VIOLATION);
        if (avh) RemoveVectoredExceptionHandler(avh);
    }

    /* L1: PEB->ApiSetMap v6 flags & empty ValueOffset */
    const BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    const BYTE *map = *(const BYTE *const *)(peb + 0x68);
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    const BYTE *map = *(const BYTE *const *)(peb + 0x38);
#endif
    CHECK(map != NULL);
    if (map) {
        const ULONG *hdr = (const ULONG *)map;
        ULONG count = hdr[3], entry_off = hdr[4];
        CHECK(hdr[0] == 6 && count >= 600);
        int saw_ext_flag = 0, bad_empty_off = 0;
        for (ULONG i = 0; i < count; i++) {
            const ULONG *e = (const ULONG *)(map + entry_off + i * 24);
            const WCHAR *nm = (const WCHAR *)(map + e[1]);
            if (e[2] >= 14 && nm[0] == L'e' && nm[1] == L'x' && nm[2] == L't') {
                if (e[0] & 2u) saw_ext_flag++;
            }
            if (e[5] == 0 && e[4] != 0) bad_empty_off++;
        }
        CHECK(saw_ext_flag > 50 && bad_empty_off == 0);
    }

    /* M2: LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) finds bare system32 DLL */
    HMODULE df = LoadLibraryExW(L"kernelbase.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(df != NULL);
    if (df) CHECK(FreeLibrary(df));

    /* H5: On-disk system32 & system32\wbem stub PEs exist */
    char sysdir[MAX_PATH];
    CHECK(GetSystemDirectoryA(sysdir, sizeof sysdir) > 0);
    static const char *const files[] = {
        "sechost.dll", "cryptsp.dll", "cryptbase.dll", "dxcore.dll", "netprofm.dll",
        "gdiplus.dll", "ucrtbase.dll", "d3dcompiler_47.dll", "dinput8.dll", "ddraw.dll",
        "xaudio2_8.dll", "xaudio2_9.dll", "hrtfapo.dll",
        "wbem\\wbemprox.dll", "wbem\\wbemdisp.dll", "wbem\\wmiutils.dll",
    };
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        char fp[MAX_PATH + 64];
        snprintf(fp, sizeof fp, "%s\\%s", sysdir, files[i]);
        DWORD attr = GetFileAttributesA(fp);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            printf("FAIL missing system32 stub: %s\n", fp);
            fails++;
        }
    }
}

/* ---- Round 2 review regressions (H1-H4, M1-M2, L1, L5) ---- */
static void test_round2_regressions(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");

    /* H1: shlwapi!*Wrap* across gdi32/comdlg32/version/winmm/mpr + urlmon propsys exports */
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL);
    if (shlw) {
        /* Windows 11 10.0.26100 exports the wrappers by number only: no *WrapW name among shlwapi.dll's rows of
         * tests/win_oracle/q1440 q1440_exports_*.tsv, but "shlwapi.dll 300 - GDI32.CreateFontW" and so on */
        static const struct { WORD ord; const char *dll, *name, *wrap; } wraps[] = {
            { 300, "gdi32.dll", "CreateFontW", "CreateFontWrapW" }, { 48, "gdi32.dll", "CreateDCW", "CreateDCWrapW" },
            { 93, "gdi32.dll", "GetTextMetricsW", "GetTextMetricsWrapW" }, { 299, "gdi32.dll", "ExtTextOutW", "ExtTextOutWrapW" },
            { 403, "comdlg32.dll", "GetOpenFileNameW", "GetOpenFileNameWrapW" }, { 389, "comdlg32.dll", "GetSaveFileNameW", "GetSaveFileNameWrapW" },
            { 402, "comdlg32.dll", "PrintDlgW", "PrintDlgWrapW" }, { 351, "version.dll", "GetFileVersionInfoW", "GetFileVersionInfoWrapW" },
            { 350, "version.dll", "GetFileVersionInfoSizeW", "GetFileVersionInfoSizeWrapW" }, { 352, "version.dll", "VerQueryValueW", "VerQueryValueWrapW" },
            { 289, "winmm.dll", "PlaySoundW", "PlaySoundWrapW" }, { 391, "mpr.dll", "WNetGetLastErrorW", "WNetGetLastErrorWrapW" },
        };
        for (size_t i = 0; i < sizeof wraps / sizeof wraps[0]; i++) {
            FARPROC p = GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)wraps[i].ord);
            if (!p || p != GetProcAddress(LoadLibraryA(wraps[i].dll), wraps[i].name)) {
                printf("FAIL shlwapi #%u is not %s!%s\n", wraps[i].ord, wraps[i].dll, wraps[i].name);
                fails++;
            }
            if (GetProcAddress(shlw, wraps[i].wrap)) {
                printf("FAIL shlwapi has the name %s\n", wraps[i].wrap);
                fails++;
            }
        }
        FreeLibrary(shlw);
    }
    HMODULE urlm = LoadLibraryA("urlmon.dll");
    CHECK(urlm != NULL);
    if (urlm) {
        static const char *const ps_syms[] = {
            "InitPropVariantFromBuffer", "InitVariantFromBuffer",
            "InitVariantFromGUIDAsString", "PropVariantToGUID",
            "VariantCompare", "VariantToGUID"
        };
        for (size_t i = 0; i < sizeof ps_syms / sizeof ps_syms[0]; i++) {
            CHECK(GetProcAddress(urlm, ps_syms[i]) != NULL);
            CHECK(eat_find(urlm, ps_syms[i]) != NULL);
        }
        FreeLibrary(urlm);
    }

    /* H2: ext-ms-win-printer-winspool-* maps to "winspool.drv" (NOT "winspool.drv.dll") */
    const BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    const BYTE *map = *(const BYTE *const *)(peb + 0x68);
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    const BYTE *map = *(const BYTE *const *)(peb + 0x38);
#endif
    if (map) {
        const ULONG *hdr = (const ULONG *)map;
        ULONG count = hdr[3], entry_off = hdr[4];
        int found_ws = 0, bad_ws_dll = 0;
        for (ULONG i = 0; i < count; i++) {
            const ULONG *e = (const ULONG *)(map + entry_off + i * 24);
            const WCHAR *nm = (const WCHAR *)(map + e[1]);
            ULONG nchars = e[2] / 2;
            if (nchars >= 31 && !wcsncmp(nm, L"ext-ms-win-printer-winspool-", 28)) {
                CHECK(e[5] == 1);
                if (e[5] == 1) {
                    const ULONG *ve = (const ULONG *)(map + e[4]);
                    const WCHAR *val = (const WCHAR *)(map + ve[3]);
                    ULONG vchars = ve[4] / 2;
                    found_ws++;
                    if (vchars != 12 || wcsncmp(val, L"winspool.drv", 12) != 0) bad_ws_dll++;
                }
            }
        }
        CHECK(found_ws == 3 && bad_ws_dll == 0);
    }
    HMODULE hws1 = LoadLibraryA("winspool.drv");
    HMODULE hws2 = LoadLibraryA("ext-ms-win-printer-winspool-l1-1-0.dll");
    CHECK(hws1 != NULL && hws2 == hws1);
    if (hws2) FreeLibrary(hws2);
    if (hws1) FreeLibrary(hws1);

    /* M2: kernelbase PE EAT exports CommandLineToArgvW (via api-ms-win-core-commandlinetoargv-l1-1-0) */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL && eat_find(kb, "CommandLineToArgvW") != NULL);
    HMODULE hcmd = LoadLibraryA("api-ms-win-core-commandlinetoargv-l1-1-0.dll");
    CHECK(hcmd == kb && GetProcAddress(hcmd, "CommandLineToArgvW") != NULL);
    if (hcmd) FreeLibrary(hcmd);

    /* H3: Host memory VirtualProtect(PAGE_NOACCESS) -> VirtualQuery -> restore PAGE_READWRITE */
    HANDLE heap = GetProcessHeap();
    BYTE *hblk = (BYTE *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 0x3000);
    CHECK(hblk != NULL);
    if (hblk) {
        BYTE *pg = (BYTE *)(((uintptr_t)hblk + 0xFFF) & ~(uintptr_t)0xFFF);
        pg[0] = 0x42;
        DWORD old1 = 0, old2 = 0;
        CHECK(VirtualProtect(pg, 0x1000, PAGE_NOACCESS, &old1));
        CHECK((old1 & 0xFF) == PAGE_READWRITE);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi);
        CHECK_EQ(mbi.State, MEM_COMMIT);
        CHECK_EQ(mbi.Protect, PAGE_NOACCESS);
        CHECK(VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old2));
        CHECK_EQ(old2, PAGE_NOACCESS);
        CHECK_EQ(pg[0], 0x42);
        pg[0] = 0x77;
        CHECK_EQ(pg[0], 0x77);
        HeapFree(heap, 0, hblk);
    }

    /* H4: LdrLoadDll with IMAGE_FILE_EXECUTABLE_IMAGE (0x2) loads real image, NOT datafile (base|1) */
    typedef NTSTATUS (WINAPI *ldr_load_t)(const WCHAR *, ULONG *, const USTR_ *, HMODULE *);
    typedef NTSTATUS (WINAPI *ldr_unload_t)(HMODULE);
    ldr_load_t pLdrLoad = (ldr_load_t)(void *)GetProcAddress(nt, "LdrLoadDll");
    ldr_unload_t pLdrUnload = (ldr_unload_t)(void *)GetProcAddress(nt, "LdrUnloadDll");
    CHECK(pLdrLoad && pLdrUnload);
    if (pLdrLoad && pLdrUnload) {
        WCHAR wver[] = L"version.dll";
        USTR_ uver; init_us(&uver, wver);
        ULONG chars = IMAGE_FILE_EXECUTABLE_IMAGE; /* 0x2: must NOT be treated as LOAD_LIBRARY_AS_DATAFILE */
        HMODULE hmod = NULL;
        CHECK_EQ(pLdrLoad(NULL, &chars, &uver, &hmod), ST_SUCCESS);
        CHECK(hmod != NULL && (((uintptr_t)hmod) & 3u) == 0);
        if (hmod) {
            CHECK(GetProcAddress(hmod, "VerQueryValueW") != NULL);
            CHECK_EQ(pLdrUnload(hmod), ST_SUCCESS);
        }
        CHECK_EQ(pLdrLoad(NULL, (ULONG *)(uintptr_t)0x100, &uver, &hmod), ST_ACCESS_VIOLATION);
    }

    /* M1: NtNotifyChangeDirectoryFile probes the IOSB before the handle (Wine ntdll change.c: all NULL ->
     * STATUS_ACCESS_VIOLATION) */
    typedef NTSTATUS (WINAPI *nt_ncdf_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);
    nt_ncdf_t pNcdf = (nt_ncdf_t)(void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    CHECK(pNcdf != NULL);
    if (pNcdf) {
        CHECK_EQ(pNcdf((HANDLE)(uintptr_t)0xDEAD0, NULL, NULL, NULL, NULL, (void *)(uintptr_t)0x100, 64, 1, FALSE), ST_ACCESS_VIOLATION);
        CHECK_EQ(pNcdf((HANDLE)(INT_PTR)-1, NULL, NULL, NULL, NULL, (void *)(uintptr_t)0x100, 64, 1, FALSE), ST_ACCESS_VIOLATION);
    }

    /* L1: NtFreeVirtualMemory with base/size inside freed range returns STATUS_ACCESS_VIOLATION (no SIGSEGV) */
    typedef NTSTATUS (WINAPI *nfvm_t)(HANDLE, void **, SIZE_T *, ULONG);
    nfvm_t pNfvm = (nfvm_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    if (pNfvm) {
        void *mem = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(mem != NULL);
        if (mem) {
            void **pbase = (void **)mem;
            SIZE_T *psize = (SIZE_T *)((BYTE *)mem + 0x100);
            *pbase = mem;
            *psize = 0;
            CHECK_EQ(pNfvm(GetCurrentProcess(), pbase, psize, MEM_RELEASE), ST_ACCESS_VIOLATION);
        }
    }

    /* L5: ApiSetQueryApiSetPresenceEx enforces revision upper bound (l1-1-99 rejected vs Win10 l1-1-7) */
    typedef NTSTATUS (WINAPI *pres_ex_t)(const USTR_ *, BOOLEAN *, BOOLEAN *);
    pres_ex_t pPresEx = (pres_ex_t)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    if (pPresEx) {
        WCHAR wrev[] = L"api-ms-win-core-memory-l1-1-99";
        USTR_ urev; init_us(&urev, wrev);
        BOOLEAN ins = 7, pres = 7;
        CHECK_EQ(pPresEx(&urev, &ins, &pres), ST_SUCCESS);
        CHECK(ins == FALSE && pres == FALSE);

        WCHAR wok[] = L"api-ms-win-core-memory-l1-1-0";
        USTR_ uok; init_us(&uok, wok);
        ins = 0; pres = 0;
        CHECK_EQ(pPresEx(&uok, &ins, &pres), ST_SUCCESS);
        CHECK(ins == TRUE && pres == TRUE);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--fastfail")) {
        __asm__ volatile("mov $5, %%ecx; int $0x29" ::: "ecx");
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "--vmchild")) {
        void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        printf("%llx\n", (unsigned long long)(uintptr_t)p);
        fflush(stdout);
        Sleep(10000);
        return 0;
    }
    test_fastfail_exit_code(argv[0]);
    test_nt_precedence_and_handles();
    test_vm_parity(argv[0]);
    test_loader_parity();
    test_round2_regressions();
    if (!fails) {
        printf("SIBLING_SWEEP_455 OK\n");
        return 0;
    }
    printf("SIBLING_SWEEP_455 FAILED (%d failures)\n", fails);
    return 1;
}
