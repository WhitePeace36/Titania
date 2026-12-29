/*
 * Regression test for Bug Hunt 33 P1/P2/P3 batch (ntdll_obj, ntdll_syscalls_ext, process_env, ws2_32_ext):
 *   1. H33-SC-03:     ntdll_obj O(N) NUL/U+FFFF escaping on large NT object names + NtQueryObject round-trip
 *   2. H33-UNIFY-03:  src/util/oa_probe.h unification across ntdll_obj & ntdll_syscalls_ext (alignment, SD, SQOS, sweep272)
 *   3. H33-PERF-11:   NtAlertThreadByThreadId / NtWaitForAlertByThreadId self + cross-thread + invalid CID
 *   4. H33-SC-02:     NtGetNlsSectionPtr(type=14, id) single-memfd reuse across 1500+ distinct IDs (zero FD leak)
 *   5. H33-SC-12:     NtLoadDriver O(N) leading-backslash stripping in parse_driver_reg_path
 *   6. H33-CONT-05:   process_env sharded CiDirCache + off-lock lstat/ci_wait/8.3 short-name concurrent stress
 *   7. H33-PERF-14:   GetCommandLineW / GetCommandLineA fast paths + live PEB CommandLine.Buffer parity
 *   8. H33-AV-04:     WSADuplicateSocketW fault-path rollback (WSAEFAULT, zero handle leak) + valid dup
 *   9. H33-CONT-11:   Wah* handle context table + helper + notification concurrent rwlock & atomic refcount stress
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

#define ST_SUCCESS               ((NTSTATUS_)0x00000000u)
#define ST_ALERTED               ((NTSTATUS_)0x00000101u)
#define ST_TIMEOUT               ((NTSTATUS_)0x00000102u)
#define ST_DATATYPE_MISALIGN     ((NTSTATUS_)0x80000002u)
#define ST_ACCESS_VIOLATION      ((NTSTATUS_)0xC0000005u)
#define ST_INVALID_CID           ((NTSTATUS_)0xC000000Bu)
#define ST_OBJECT_NAME_INVALID   ((NTSTATUS_)0xC0000033u)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS_)0xC0000034u)
#define ST_PRIVILEGE_NOT_HELD    ((NTSTATUS_)0xC0000061u)

typedef NTSTATUS_ (WINAPI *pNtCreateEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtOpenEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtCreateDirectoryObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (WINAPI *pNtCreatePort_t)(HANDLE *, OBJECT_ATTRIBUTES_ *, ULONG, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateMailslotFile_t)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtGetNlsSectionPtr_t)(ULONG, ULONG, PVOID, PVOID *, SIZE_T *);
typedef NTSTATUS_ (WINAPI *pNtLoadDriver_t)(UNICODE_STRING_ *);
typedef NTSTATUS_ (WINAPI *pNtAlertThreadByThreadId_t)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtWaitForAlertByThreadId_t)(PVOID, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtClose_t)(HANDLE);

static void init_us(UNICODE_STRING_ *us, WCHAR *buf, USHORT byte_len, USHORT max_len)
{
    us->Length = byte_len;
    us->MaximumLength = max_len;
    us->Buffer = buf;
}

static void init_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

/* ---- 1. H33-SC-03: O(N) NUL / U+FFFF escaping on large NT object names ---- */
static void test_h33_sc_03_object_name_escaping(HMODULE ntdll)
{
    pNtCreateEvent_t pCreate = (pNtCreateEvent_t)(void *)GetProcAddress(ntdll, "NtCreateEvent");
    pNtOpenEvent_t pOpen = (pNtOpenEvent_t)(void *)GetProcAddress(ntdll, "NtOpenEvent");
    pNtQueryObject_t pQuery = (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    pNtClose_t pClose = (pNtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreate && pOpen && pQuery && pClose, "ntdll event exports present");
    if (!pCreate || !pOpen || !pQuery || !pClose) return;

    const WCHAR pfx[] = L"\\BaseNamedObjects\\h33_esc_";
    const size_t pfx_len = wcslen(pfx);
    const size_t payload = 16000; /* 8000 NUL + 8000 U+FFFF -> would be O(N^2) ~512MB memmove before fix */
    const size_t total = pfx_len + payload;
    WCHAR *name = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (total + 1) * sizeof(WCHAR));
    WCHAR *alt  = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (total + 1) * sizeof(WCHAR));
    CHECK(name && alt, "alloc large name buffers");
    if (!name || !alt) return;

    memcpy(name, pfx, pfx_len * sizeof(WCHAR));
    for (size_t i = 0; i < payload; i++)
        name[pfx_len + i] = (i & 1) ? (WCHAR)0xFFFF : (WCHAR)0x0000;
    name[total] = 0;
    memcpy(alt, name, (total + 1) * sizeof(WCHAR));
    alt[pfx_len + 100] = (WCHAR)0xFFFF; /* flip one NUL -> U+FFFF */

    UNICODE_STRING_ us, us_alt, us_short;
    init_us(&us, name, (USHORT)(total * 2), (USHORT)(total * 2));
    init_us(&us_alt, alt, (USHORT)(total * 2), (USHORT)(total * 2));
    init_us(&us_short, name, (USHORT)(pfx_len * 2), (USHORT)(pfx_len * 2));

    OBJECT_ATTRIBUTES_ oa, oa_alt, oa_short;
    init_oa(&oa, &us, 0);
    init_oa(&oa_alt, &us_alt, 0);
    init_oa(&oa_short, &us_short, 0);

    ULONGLONG t0 = GetTickCount64();
    HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
    NTSTATUS_ st = pCreate(&h1, EVENT_ALL_ACCESS, &oa, 1, FALSE);
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(st == ST_SUCCESS && h1 != NULL, "NtCreateEvent large NUL/0xFFFF name st=0x%lx", (unsigned long)st);
    CHECK(dt < 2000, "large NUL/0xFFFF name escape took %llu ms (expected linear)", (unsigned long long)dt);

    st = pOpen(&h2, EVENT_ALL_ACCESS, &oa);
    CHECK(st == ST_SUCCESS && h2 != NULL, "NtOpenEvent exact NUL/0xFFFF match st=0x%lx", (unsigned long)st);

    st = pOpen(&h3, EVENT_ALL_ACCESS, &oa_alt);
    CHECK(st == ST_OBJECT_NAME_NOT_FOUND && h3 == NULL, "NtOpenEvent NUL-vs-0xFFFF distinct st=0x%lx", (unsigned long)st);

    st = pOpen(&h3, EVENT_ALL_ACCESS, &oa_short);
    CHECK(st == ST_OBJECT_NAME_NOT_FOUND && h3 == NULL, "NtOpenEvent truncated prefix distinct st=0x%lx", (unsigned long)st);

    /* Query back via NtQueryObject(ObjectNameInformation=1) and check round-trip */
    ULONG qlen = (ULONG)(sizeof(UNICODE_STRING_) + (total + 64) * sizeof(WCHAR));
    BYTE *qbuf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, qlen);
    CHECK(qbuf != NULL, "alloc query buffer");
    if (h1 && qbuf) {
        ULONG ret = 0;
        st = pQuery(h1, 1, qbuf, qlen, &ret);
        UNICODE_STRING_ *qus = (UNICODE_STRING_ *)qbuf;
        CHECK(st == ST_SUCCESS && qus->Length >= (USHORT)(payload * 2), "NtQueryObject round-trip st=0x%lx len=%u",
              (unsigned long)st, (unsigned)qus->Length);
        if (st == ST_SUCCESS && qus->Buffer && qus->Length >= (USHORT)(payload * 2)) {
            size_t qchars = qus->Length / 2;
            const WCHAR *tail = qus->Buffer + (qchars - payload);
            int mismatch = 0;
            for (size_t i = 0; i < payload; i++) {
                WCHAR exp = (i & 1) ? (WCHAR)0xFFFF : (WCHAR)0x0000;
                if (tail[i] != exp) { mismatch = 1; break; }
            }
            CHECK(!mismatch, "NtQueryObject preserved all 16000 NUL/0xFFFF code units");
        }
    }
    if (qbuf) HeapFree(GetProcessHeap(), 0, qbuf);
    if (h2) pClose(h2);
    if (h1) pClose(h1);
    HeapFree(GetProcessHeap(), 0, alt);
    HeapFree(GetProcessHeap(), 0, name);
}

/* ---- 2. H33-UNIFY-03: unified OBJECT_ATTRIBUTES probing across ntdll_obj & ntdll_syscalls_ext ---- */
static void test_h33_unify_03_oa_probe(HMODULE ntdll, void *unmapped)
{
    pNtCreateDirectoryObject_t pCreateDir = (pNtCreateDirectoryObject_t)(void *)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject_t pOpenDir = (pNtOpenDirectoryObject_t)(void *)GetProcAddress(ntdll, "NtOpenDirectoryObject");
    pNtCreatePort_t pCreatePort = (pNtCreatePort_t)(void *)GetProcAddress(ntdll, "NtCreatePort");
    pNtCreateMailslotFile_t pCreateMs = (pNtCreateMailslotFile_t)(void *)GetProcAddress(ntdll, "NtCreateMailslotFile");
    pNtClose_t pClose = (pNtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreateDir && pOpenDir && pCreatePort && pCreateMs && pClose, "oa_probe ntdll exports present");
    if (!pCreateDir || !pOpenDir || !pCreatePort || !pCreateMs || !pClose) return;

    HANDLE h = NULL;
    NTSTATUS_ st;

    /* 2a. Unmapped SQOS pointer rejected with STATUS_ACCESS_VIOLATION on both ntdll_obj & ntdll_syscalls_ext */
    WCHAR dir_name[] = L"\\BaseNamedObjects";
    UNICODE_STRING_ us_dir;
    init_us(&us_dir, dir_name, (USHORT)(wcslen(dir_name) * 2), (USHORT)(wcslen(dir_name) * 2));
    OBJECT_ATTRIBUTES_ oa_sqos;
    init_oa(&oa_sqos, &us_dir, 0x40 /* OBJ_CASE_INSENSITIVE */);
    oa_sqos.SecurityQualityOfService = unmapped;

    st = pOpenDir(&h, 1, &oa_sqos);
    CHECK(st == ST_ACCESS_VIOLATION, "NtOpenDirectoryObject bad SQOS -> AV (got 0x%lx)", (unsigned long)st);

    WCHAR new_dir[] = L"\\BaseNamedObjects\\h33_sqos_dir";
    UNICODE_STRING_ us_nd;
    init_us(&us_nd, new_dir, (USHORT)(wcslen(new_dir) * 2), (USHORT)(wcslen(new_dir) * 2));
    init_oa(&oa_sqos, &us_nd, 0x40);
    oa_sqos.SecurityQualityOfService = unmapped;
    st = pCreateDir(&h, 0xF, &oa_sqos);
    CHECK(st == ST_ACCESS_VIOLATION, "NtCreateDirectoryObject bad SQOS -> AV (got 0x%lx)", (unsigned long)st);

    OBJECT_ATTRIBUTES_ oa_port;
    init_oa(&oa_port, NULL, 0);
    oa_port.SecurityQualityOfService = unmapped;
    st = pCreatePort(&h, &oa_port, 256, 256, 0);
    CHECK(st == ST_ACCESS_VIOLATION, "NtCreatePort bad SQOS -> AV (got 0x%lx)", (unsigned long)st);

    /* 2b. Unmapped SecurityDescriptor on NtCreateMailslotFile -> AV */
    WCHAR ms_name[] = L"\\Device\\Mailslot\\h33_test_ms_sd";
    UNICODE_STRING_ us_ms;
    init_us(&us_ms, ms_name, (USHORT)(wcslen(ms_name) * 2), (USHORT)(wcslen(ms_name) * 2));
    OBJECT_ATTRIBUTES_ oa_ms;
    init_oa(&oa_ms, &us_ms, 0x40);
    oa_ms.SecurityDescriptor = unmapped;
    IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
    st = pCreateMs(&h, GENERIC_READ | SYNCHRONIZE, &oa_ms, &iosb, 0, 0, 0, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "NtCreateMailslotFile bad SD -> AV (got 0x%lx)", (unsigned long)st);

    /* 2c. Misaligned OA pointer on NtCreatePort -> STATUS_DATATYPE_MISALIGNMENT on x64 (WoW64 thunks align on i386) */
    BYTE raw_oa[sizeof(OBJECT_ATTRIBUTES_) + 16];
    memset(raw_oa, 0, sizeof raw_oa);
    OBJECT_ATTRIBUTES_ aligned_oa;
    init_oa(&aligned_oa, NULL, 0);
    memcpy(raw_oa + 1, &aligned_oa, sizeof aligned_oa);
    h = NULL;
    st = pCreatePort(&h, (OBJECT_ATTRIBUTES_ *)(raw_oa + 1), 256, 256, 0);
#if defined(__x86_64__)
    CHECK(st == ST_DATATYPE_MISALIGN, "NtCreatePort misaligned OA -> MISALIGNMENT (got 0x%lx)", (unsigned long)st);
#else
    CHECK(st == ST_SUCCESS && h != NULL, "NtCreatePort misaligned OA on WoW64 -> SUCCESS (got 0x%lx)", (unsigned long)st);
    if (h) pClose(h);
#endif

    /* 2d. Odd UNICODE_STRING.Buffer -> STATUS_DATATYPE_MISALIGNMENT */
    BYTE odd_buf[64] = { 0 };
    UNICODE_STRING_ us_odd;
    init_us(&us_odd, (WCHAR *)(odd_buf + 1), 8, 8);
    OBJECT_ATTRIBUTES_ oa_odd;
    init_oa(&oa_odd, &us_odd, 0x40);
    st = pCreatePort(&h, &oa_odd, 256, 256, 0);
    CHECK(st == ST_DATATYPE_MISALIGN, "NtCreatePort odd us.Buffer -> MISALIGNMENT (got 0x%lx)", (unsigned long)st);

    /* 2e. sweep272 parity: Length > MaximumLength rejected on Open, accepted on Create */
    UNICODE_STRING_ us_over;
    init_us(&us_over, dir_name, (USHORT)(wcslen(dir_name) * 2), 4);
    OBJECT_ATTRIBUTES_ oa_over;
    init_oa(&oa_over, &us_over, 0x40);
    st = pOpenDir(&h, 1, &oa_over);
    CHECK(st == ST_OBJECT_NAME_INVALID, "NtOpenDirectoryObject Len>MaxLen -> OBJECT_NAME_INVALID (got 0x%lx)", (unsigned long)st);

    WCHAR pname[64];
    swprintf(pname, 64, L"\\RPC Control\\h33_sw272_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us_pover;
    init_us(&us_pover, pname, (USHORT)(wcslen(pname) * 2), 4);
    OBJECT_ATTRIBUTES_ oa_pover;
    init_oa(&oa_pover, &us_pover, 0x40);
    h = NULL;
    st = pCreatePort(&h, &oa_pover, 256, 256, 0);
    CHECK(st == ST_SUCCESS && h != NULL, "NtCreatePort Len>MaxLen accepted (sweep272) st=0x%lx", (unsigned long)st);
    if (h) pClose(h);
}

/* ---- 3. H33-PERF-11: NtAlertThreadByThreadId fast path & cross-thread wake ---- */
typedef struct {
    pNtAlertThreadByThreadId_t pAlert;
    HANDLE target_tid;
} AlertArg;

static DWORD WINAPI alert_worker(LPVOID p)
{
    AlertArg *a = (AlertArg *)p;
    Sleep(25);
    return (DWORD)a->pAlert(a->target_tid);
}

static void test_h33_perf_11_alert_tid(HMODULE ntdll)
{
    pNtAlertThreadByThreadId_t pAlert = (pNtAlertThreadByThreadId_t)(void *)GetProcAddress(ntdll, "NtAlertThreadByThreadId");
    pNtWaitForAlertByThreadId_t pWait = (pNtWaitForAlertByThreadId_t)(void *)GetProcAddress(ntdll, "NtWaitForAlertByThreadId");
    CHECK(pAlert && pWait, "NtAlertThreadByThreadId/NtWaitForAlertByThreadId exports present");
    if (!pAlert || !pWait) return;

    HANDLE self_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    LARGE_INTEGER zero = { .QuadPart = 0 };
    /* Drain any leftover alert */
    (void)pWait(NULL, &zero);

    NTSTATUS_ st = pAlert(self_tid);
    CHECK(st == ST_SUCCESS, "self NtAlertThreadByThreadId -> SUCCESS (got 0x%lx)", (unsigned long)st);
    st = pWait(NULL, &zero);
    CHECK(st == ST_ALERTED, "NtWaitForAlertByThreadId consumes self alert (got 0x%lx)", (unsigned long)st);
    st = pWait(NULL, &zero);
    CHECK(st == ST_TIMEOUT, "second zero-timeout wait -> TIMEOUT (got 0x%lx)", (unsigned long)st);

    /* Cross-thread wake */
    AlertArg arg = { pAlert, self_tid };
    HANDLE th = CreateThread(NULL, 0, alert_worker, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread for cross-thread alert");
    if (th) {
        LARGE_INTEGER rel = { .QuadPart = -50000000LL }; /* 5s */
        st = pWait(NULL, &rel);
        CHECK(st == ST_ALERTED, "cross-thread NtAlertThreadByThreadId woke waiter (got 0x%lx)", (unsigned long)st);
        WaitForSingleObject(th, 5000);
        DWORD ec = 1;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0, "worker alert exit=0 (got 0x%lx)", (unsigned long)ec);
        CloseHandle(th);
    }

    st = pAlert((HANDLE)(ULONG_PTR)0x7FFFFFFCu);
    CHECK(st == ST_INVALID_CID, "bogus TID -> STATUS_INVALID_CID (got 0x%lx)", (unsigned long)st);
}

/* ---- 4. H33-SC-02: NtGetNlsSectionPtr(type=14) zero memfd leak across 1500+ distinct IDs ---- */
static void test_h33_sc_02_nls_type14(HMODULE ntdll)
{
    pNtGetNlsSectionPtr_t pNls = (pNtGetNlsSectionPtr_t)(void *)GetProcAddress(ntdll, "NtGetNlsSectionPtr");
    CHECK(pNls != NULL, "NtGetNlsSectionPtr export present");
    if (!pNls) return;

    void *p0 = NULL, *p9999 = NULL;
    SIZE_T s0 = 0, s9999 = 0;
    NTSTATUS_ st0 = pNls(14, 0, NULL, &p0, &s0);
    NTSTATUS_ st9 = pNls(14, 9999, NULL, &p9999, &s9999);
    CHECK(st0 == ST_SUCCESS && p0 && s0 == 0x3000, "NtGetNlsSectionPtr(14,0) st=0x%lx sz=0x%Ix", (unsigned long)st0, (size_t)s0);
    CHECK(st9 == ST_SUCCESS && p9999 && s9999 == 0x3000 && p9999 != p0, "NtGetNlsSectionPtr(14,9999) distinct view");
    if (p0 && p9999) {
        CHECK(memcmp(p0, p9999, 0x3000) == 0, "type=14 id=0 and id=9999 have identical table bytes");
    }
    if (p0) UnmapViewOfFile(p0);
    if (p9999) UnmapViewOfFile(p9999);

    /* 1500 distinct IDs exceeds default RLIMIT_NOFILE=1024 if a memfd were leaked per ID */
    int ok_cnt = 0;
    for (ULONG id = 1; id <= 1500; id++) {
        void *p = NULL;
        SIZE_T sz = 0;
        NTSTATUS_ st = pNls(14, id, NULL, &p, &sz);
        if (st == ST_SUCCESS && p && sz == 0x3000) {
            ok_cnt++;
            UnmapViewOfFile(p);
        } else {
            break;
        }
    }
    CHECK(ok_cnt == 1500, "NtGetNlsSectionPtr(14, 1..1500) zero FD leak (%d/1500 succeeded)", ok_cnt);
}

/* ---- 5. H33-SC-12: NtLoadDriver linear leading-backslash strip ---- */
static void test_h33_sc_12_load_driver_slashes(HMODULE ntdll)
{
    pNtLoadDriver_t pLoad = (pNtLoadDriver_t)(void *)GetProcAddress(ntdll, "NtLoadDriver");
    CHECK(pLoad != NULL, "NtLoadDriver export present");
    if (!pLoad) return;

    const WCHAR pfx[] = L"\\Registry\\Machine\\";
    const WCHAR suf[] = L"System\\CurrentControlSet\\Services\\h33_no_such_drv";
    const size_t nslashes = 12000;
    size_t len = wcslen(pfx) + nslashes + wcslen(suf);
    WCHAR *buf = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
    CHECK(buf != NULL, "alloc NtLoadDriver test path");
    if (!buf) return;
    memcpy(buf, pfx, wcslen(pfx) * sizeof(WCHAR));
    for (size_t i = 0; i < nslashes; i++) buf[wcslen(pfx) + i] = L'\\';
    memcpy(buf + wcslen(pfx) + nslashes, suf, (wcslen(suf) + 1) * sizeof(WCHAR));

    UNICODE_STRING_ us;
    init_us(&us, buf, (USHORT)(len * 2), (USHORT)(len * 2));
    ULONGLONG t0 = GetTickCount64();
    NTSTATUS_ st = pLoad(&us);
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(st == ST_PRIVILEGE_NOT_HELD || st == ST_OBJECT_NAME_NOT_FOUND, "NtLoadDriver slashes st=0x%lx", (unsigned long)st);
    CHECK(dt < 1000, "NtLoadDriver leading-slash strip took %llu ms", (unsigned long long)dt);
    HeapFree(GetProcessHeap(), 0, buf);
}

/* ---- 6. H33-CONT-05: sharded CiDirCache + off-lock lstat/ci_wait/8.3 concurrent stress ---- */
typedef struct {
    WCHAR dir[MAX_PATH];
    int tid_idx;
    volatile LONG *errs;
} CiStressArg;

static DWORD WINAPI ci_stress_worker(LPVOID p)
{
    CiStressArg *a = (CiStressArg *)p;
    WCHAR path[MAX_PATH + 64], spath[MAX_PATH + 64];
    for (int iter = 0; iter < 80; iter++) {
        int f = (a->tid_idx * 37 + iter) % 160;
        /* Mixed-case lookup exercising CiDirCache warm hits */
        swprintf(path, MAX_PATH + 64, L"%s\\LoNgFiLeNaMe_%04d.TxT", a->dir, f);
        DWORD attr = GetFileAttributesW(path);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            InterlockedIncrement(a->errs);
            break;
        }
        /* Exercise 8.3 short-name resolution off-lock */
        if ((iter & 7) == 0) {
            DWORD r = GetShortPathNameW(path, spath, MAX_PATH + 64);
            if (!r || GetFileAttributesW(spath) == INVALID_FILE_ATTRIBUTES) {
                InterlockedIncrement(a->errs);
                break;
            }
        }
        /* Create + stat + delete a dynamic file in the watched dir */
        if ((iter & 15) == 3) {
            swprintf(path, MAX_PATH + 64, L"%s\\DyN_%d_%d.tmp", a->dir, a->tid_idx, iter);
            HANDLE fh = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh == INVALID_HANDLE_VALUE) { InterlockedIncrement(a->errs); break; }
            CloseHandle(fh);
            swprintf(path, MAX_PATH + 64, L"%s\\dYn_%d_%d.TMP", a->dir, a->tid_idx, iter);
            if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) { InterlockedIncrement(a->errs); break; }
            DeleteFileW(path);
            if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) { InterlockedIncrement(a->errs); break; }
        }
    }
    return 0;
}

static void test_h33_cont_05_ci_dir_cache(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH + 64];
    DWORD tl = GetTempPathW(MAX_PATH, tmp);
    CHECK(tl > 0 && tl < MAX_PATH - 40, "GetTempPathW");
    if (!tl) return;
    swprintf(base, MAX_PATH, L"%sh33_cidir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);

    /* Create 4 sibling directories (different shards), dir 0 has 160 files (>= MIN_WATCH=128) */
    for (int d = 0; d < 4; d++) {
        swprintf(dir, MAX_PATH, L"%s\\sub_%d", base, d);
        CreateDirectoryW(dir, NULL);
        int cnt = (d == 0) ? 160 : 16;
        for (int i = 0; i < cnt; i++) {
            swprintf(fpath, MAX_PATH + 64, L"%s\\LongFileName_%04d.txt", dir, i);
            HANDLE h = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }

    /* Warm cache + trigger watch on sub_0 */
    swprintf(dir, MAX_PATH, L"%s\\sub_0", base);
    swprintf(fpath, MAX_PATH + 64, L"%s\\longfilename_0000.txt", dir);
    CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "initial CI lookup on 160-file dir");

    /* Run 6 concurrent threads hammering sub_0 (watched) + short names + create/delete churn */
    volatile LONG errs = 0;
    CiStressArg args[6];
    HANDLE ths[6];
    for (int i = 0; i < 6; i++) {
        wcscpy(args[i].dir, dir);
        args[i].tid_idx = i;
        args[i].errs = &errs;
        ths[i] = CreateThread(NULL, 0, ci_stress_worker, &args[i], 0, NULL);
    }
    WaitForMultipleObjects(6, ths, TRUE, 15000);
    for (int i = 0; i < 6; i++) if (ths[i]) CloseHandle(ths[i]);
    CHECK(errs == 0, "CiDirCache concurrent watched+8.3+churn stress errs=%ld", (long)errs);

    /* Cleanup temp dirs */
    for (int d = 0; d < 4; d++) {
        swprintf(dir, MAX_PATH, L"%s\\sub_%d", base, d);
        int cnt = (d == 0) ? 160 : 16;
        for (int i = 0; i < cnt; i++) {
            swprintf(fpath, MAX_PATH + 64, L"%s\\LongFileName_%04d.txt", dir, i);
            DeleteFileW(fpath);
        }
        RemoveDirectoryW(dir);
    }
    RemoveDirectoryW(base);
}

/* ---- 7. H33-PERF-14: GetCommandLineW / GetCommandLineA fast path & PEB parity ---- */
static void test_h33_perf_14_cmdline(void)
{
    LPCWSTR cw = GetCommandLineW();
    LPCSTR ca = GetCommandLineA();
    CHECK(cw != NULL && cw[0] != 0, "GetCommandLineW non-empty");
    CHECK(ca != NULL && ca[0] != 0, "GetCommandLineA non-empty");
    CHECK(GetCommandLineA() == ca, "GetCommandLineA returns stable cached pointer");

    /* Verify live PEB ProcessParameters->CommandLine.Buffer parity */
#if defined(__x86_64__)
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *pp  = *(BYTE **)(peb + 0x20);
    WCHAR **cmd_buf_slot = (WCHAR **)(pp + 0x78);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    BYTE *pp  = *(BYTE **)(peb + 0x10);
    WCHAR **cmd_buf_slot = (WCHAR **)(pp + 0x44);
#endif
    WCHAR *orig = *cmd_buf_slot;
    WCHAR sentinel[] = L"h33_peb_cmdline_sentinel";
    *cmd_buf_slot = sentinel;
    LPCWSTR mutated = GetCommandLineW();
    *cmd_buf_slot = orig;
    CHECK(mutated == sentinel, "GetCommandLineW reads live PEB ProcessParameters->CommandLine.Buffer");
    CHECK(GetCommandLineW() == orig, "GetCommandLineW restored after PEB restore");
}

/* ---- 8 & 9. H33-AV-04 & H33-CONT-11: WSADuplicateSocketW rollback + Wah* concurrent stress ---- */
typedef struct {
    HANDLE Handle;
    LONG RefCount;
} WAH_CTX;

typedef DWORD (WINAPI *pWahCreateTable_t)(void **);
typedef DWORD (WINAPI *pWahDestroyTable_t)(void *);
typedef WAH_CTX *(WINAPI *pWahInsert_t)(void *, WAH_CTX *);
typedef WAH_CTX *(WINAPI *pWahRef_t)(void *, HANDLE);
typedef DWORD (WINAPI *pWahRemove_t)(void *, WAH_CTX *);
typedef DWORD (WINAPI *pWahOpenHelper_t)(HANDLE *);
typedef DWORD (WINAPI *pWahCloseHelper_t)(HANDLE);
typedef DWORD (WINAPI *pWahCreateSock_t)(HANDLE, SOCKET *);
typedef DWORD (WINAPI *pWahCloseSock_t)(HANDLE, SOCKET);
typedef DWORD (WINAPI *pWahCreateNotif_t)(HANDLE, HANDLE *);
typedef DWORD (WINAPI *pWahWaitNotif_t)(HANDLE, HANDLE, LPOVERLAPPED, void *);
typedef DWORD (WINAPI *pWahNotifyAll_t)(HANDLE);

typedef struct {
    void *table;
    HANDLE h_helper;
    pWahRef_t pRef;
    pWahCreateSock_t pCreateSock;
    pWahCloseSock_t pCloseSock;
    HANDLE key_h;
    volatile LONG *errs;
} WahStressArg;

static DWORD WINAPI wah_stress_worker(LPVOID p)
{
    WahStressArg *a = (WahStressArg *)p;
    for (int i = 0; i < 400; i++) {
        WAH_CTX *c = a->pRef(a->table, a->key_h);
        if (!c) { InterlockedIncrement(a->errs); break; }
        InterlockedDecrement(&c->RefCount);
        if ((i & 15) == 0) {
            SOCKET s = INVALID_SOCKET;
            if (a->pCreateSock(a->h_helper, &s) != 0 || s == INVALID_SOCKET) {
                InterlockedIncrement(a->errs);
                break;
            }
            if (a->pCloseSock(a->h_helper, s) != 0) {
                InterlockedIncrement(a->errs);
                break;
            }
        }
    }
    return 0;
}

static void test_h33_ws2_av04_cont11(void *ro_page, void *unmapped)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* H33-AV-04: WSADuplicateSocketW valid dup + fault rollback (200x, zero leak) */
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "create UDP socket");
    if (s != INVALID_SOCKET) {
        WSAPROTOCOL_INFOW pi;
        memset(&pi, 0, sizeof pi);
        int rc = WSADuplicateSocketW(s, GetCurrentProcessId(), &pi);
        CHECK(rc == 0, "WSADuplicateSocketW valid same-proc rc=%d err=%d", rc, WSAGetLastError());
        if (rc == 0) {
            SOCKET dup = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, &pi, 0, WSA_FLAG_OVERLAPPED);
            CHECK(dup != INVALID_SOCKET, "WSASocketW(FROM_PROTOCOL_INFO) dup valid");
            if (dup != INVALID_SOCKET) closesocket(dup);
        }
        int fault_ok = 0;
        for (int i = 0; i < 200; i++) {
            void *bad = (i & 1) ? ro_page : unmapped;
            WSASetLastError(0);
            rc = WSADuplicateSocketW(s, GetCurrentProcessId(), (LPWSAPROTOCOL_INFOW)bad);
            if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT) fault_ok++;
        }
        CHECK(fault_ok == 200, "WSADuplicateSocketW bad out-ptr rollback WSAEFAULT (%d/200)", fault_ok);
        closesocket(s);
    }

    /* H33-CONT-11: Wah* rwlock + atomic table refs + split notify mutex */
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pWahCreateTable_t pCreateTbl = (pWahCreateTable_t)(void *)GetProcAddress(ws2, "WahCreateHandleContextTable");
    pWahDestroyTable_t pDestroyTbl = (pWahDestroyTable_t)(void *)GetProcAddress(ws2, "WahDestroyHandleContextTable");
    pWahInsert_t pInsert = (pWahInsert_t)(void *)GetProcAddress(ws2, "WahInsertHandleContext");
    pWahRef_t pRef = (pWahRef_t)(void *)GetProcAddress(ws2, "WahReferenceContextByHandle");
    pWahRemove_t pRemove = (pWahRemove_t)(void *)GetProcAddress(ws2, "WahRemoveHandleContext");
    pWahOpenHelper_t pOpenH = (pWahOpenHelper_t)(void *)GetProcAddress(ws2, "WahOpenHandleHelper");
    pWahCloseHelper_t pCloseH = (pWahCloseHelper_t)(void *)GetProcAddress(ws2, "WahCloseHandleHelper");
    pWahCreateSock_t pCreateS = (pWahCreateSock_t)(void *)GetProcAddress(ws2, "WahCreateSocketHandle");
    pWahCloseSock_t pCloseS = (pWahCloseSock_t)(void *)GetProcAddress(ws2, "WahCloseSocketHandle");
    pWahOpenHelper_t pOpenN = (pWahOpenHelper_t)(void *)GetProcAddress(ws2, "WahOpenNotificationHandleHelper");
    pWahCloseHelper_t pCloseN = (pWahCloseHelper_t)(void *)GetProcAddress(ws2, "WahCloseNotificationHandleHelper");
    pWahCreateNotif_t pCreateN = (pWahCreateNotif_t)(void *)GetProcAddress(ws2, "WahCreateNotificationHandle");
    pWahWaitNotif_t pWaitN = (pWahWaitNotif_t)(void *)GetProcAddress(ws2, "WahWaitForNotification");
    pWahNotifyAll_t pNotifyAll = (pWahNotifyAll_t)(void *)GetProcAddress(ws2, "WahNotifyAllProcesses");
    CHECK(pCreateTbl && pDestroyTbl && pInsert && pRef && pRemove && pOpenH && pCloseH && pCreateS && pCloseS &&
          pOpenN && pCloseN && pCreateN && pWaitN && pNotifyAll, "Wah* exports present");

    if (pCreateTbl && pDestroyTbl && pInsert && pRef && pRemove && pOpenH && pCloseH && pCreateS && pCloseS) {
        void *tbl = NULL;
        HANDLE hh = NULL;
        CHECK(pCreateTbl(&tbl) == 0 && tbl != NULL, "WahCreateHandleContextTable");
        CHECK(pOpenH(&hh) == 0 && hh != NULL, "WahOpenHandleHelper");
        WAH_CTX ctx = { (HANDLE)(ULONG_PTR)0x1234, 1 };
        CHECK(pInsert(tbl, &ctx) == &ctx, "WahInsertHandleContext");

        volatile LONG errs = 0;
        WahStressArg arg = { tbl, hh, pRef, pCreateS, pCloseS, ctx.Handle, &errs };
        HANDLE ths[4];
        for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, wah_stress_worker, &arg, 0, NULL);
        WaitForMultipleObjects(4, ths, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (ths[i]) CloseHandle(ths[i]);
        CHECK(errs == 0 && ctx.RefCount == 1, "Wah* concurrent stress errs=%ld ref=%ld", (long)errs, (long)ctx.RefCount);
        CHECK(pRemove(tbl, &ctx) == 0, "WahRemoveHandleContext");
        CHECK(pCloseH(hh) == 0, "WahCloseHandleHelper");
        CHECK(pDestroyTbl(tbl) == 0, "WahDestroyHandleContextTable");
    }

    if (pOpenN && pCloseN && pCreateN && pWaitN && pNotifyAll) {
        HANDLE nh = NULL, hnotif = NULL;
        CHECK(pOpenN(&nh) == 0 && nh != NULL, "WahOpenNotificationHandleHelper");
        CHECK(pCreateN(nh, &hnotif) == 0 && hnotif != NULL, "WahCreateNotificationHandle");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        DWORD wr = pWaitN(nh, hnotif, &ov, NULL);
        CHECK(wr == WSA_IO_PENDING, "WahWaitForNotification pending wr=%lu", (unsigned long)wr);
        CHECK(pNotifyAll(nh) == 0, "WahNotifyAllProcesses");
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "WahNotifyAllProcesses signaled event");
        CloseHandle(ev);
        CloseHandle(hnotif);
        CHECK(pCloseN(nh) == 0, "WahCloseNotificationHandleHelper");
    }

    WSACleanup();
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    CHECK(ntdll && ro_page && unmapped, "setup ntdll/ro_page/unmapped");

    test_h33_sc_03_object_name_escaping(ntdll);
    test_h33_unify_03_oa_probe(ntdll, unmapped);
    test_h33_perf_11_alert_tid(ntdll);
    test_h33_sc_02_nls_type14(ntdll);
    test_h33_sc_12_load_driver_slashes(ntdll);
    test_h33_cont_05_ci_dir_cache();
    test_h33_perf_14_cmdline();
    test_h33_ws2_av04_cont11(ro_page, unmapped);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    printf("test_h33_p1_nt_env_ws2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H33_P1_NT_ENV_WS2_1440 OK\n");
    return g_fail ? 1 : 0;
}
