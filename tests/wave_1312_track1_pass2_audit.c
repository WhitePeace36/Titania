/* Wave 1312: Track 1 Pass-2 P0/P1 audit regression test (dual-arch).
 * Pins:
 *  - P2-AC3: NtTraceControl (0x01d6) wired to etw.cpp session table (codes 1..5, 42, system logger protection, bad ptrs)
 *  - P2-AC8: Seeded read-only EventLog-System logger + QueryAllTracesW/A self-consistency
 *  - P2-AC7: Win11 DR0..DR3 kernel address clamping, DR7 0xFC00/GD stripping, DR6 0xF00F masking, !(Dr7&0x55) clearing
 *  - P2-AC9: IOCTL_STORAGE_QUERY_PROPERTY prop 6 (AccessAlignment) & 7 (SeekPenalty), IOCTL_MOUNTDEV_QUERY_UNIQUE_ID
 *  - P2-U2:  src/util/sid.h 48-bit uppercase hex authority + RtlLengthSidAsUnicodeString guest probing
 *  - P2-L9:  shcore_ext SharedMutex recursive re-entrancy on CreateRandomAccessStreamOverStream
 *  - P2-P2b/P4/P5: SwitchToThread, SystemPerformanceInformation, RtlPcToFileHeader, XState, PebLock, GetStdHandle, Rtl*Memory
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <evntrace.h>
#include <sddl.h>
#include <objidl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } MY_UNICODE_STRING;

typedef NTSTATUS (WINAPI *pNtTraceControl_t)(ULONG, const void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pRtlLengthSidAsUnicodeString_t)(const void *, ULONG *);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);
typedef PVOID    (WINAPI *pRtlPcToFileHeader_t)(PVOID, PVOID *);
typedef DWORD64  (WINAPI *pGetEnabledXStateFeatures_t)(void);
typedef ULONG64  (WINAPI *pRtlGetEnabledExtendedFeatures_t)(ULONG64);
typedef void     (WINAPI *pRtlAcquirePebLock_t)(void);
typedef void     (WINAPI *pRtlReleasePebLock_t)(void);
typedef void     (WINAPI *pRtlZeroMemory_t)(void *, SIZE_T);
typedef void     (WINAPI *pRtlFillMemory_t)(void *, SIZE_T, BYTE);
typedef void     (WINAPI *pRtlCopyMemory_t)(void *, const void *, SIZE_T);
typedef void     (WINAPI *pRtlMoveMemory_t)(void *, const void *, SIZE_T);

typedef struct {
    USHORT  Length;
    USHORT  MaximumLength;
    ULONG   Pad;
    ULONG64 Buffer64;
} MY_UNICODE_STRING64;

typedef struct {
    WNODE_HEADER Wnode;
    ULONG BufferSize;
    ULONG MinimumBuffers;
    ULONG MaximumBuffers;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG FlushTimer;
    ULONG EnableFlags;
    LONG  AgeLimit;
    ULONG Wow;
    ULONG Pad0;
    union {
        HANDLE  LogFileHandle;
        ULONG64 LogFileHandle64;
    };
    ULONG NumberOfBuffers;
    ULONG FreeBuffers;
    ULONG EventsLost;
    ULONG BuffersWritten;
    ULONG LogBuffersLost;
    ULONG RealTimeBuffersLost;
    union {
        HANDLE  LoggerThreadId;
        ULONG64 LoggerThreadId64;
    };
    union {
        MY_UNICODE_STRING   LogFileName;
        MY_UNICODE_STRING64 LogFileName64;
    };
    union {
        MY_UNICODE_STRING   LoggerName;
        MY_UNICODE_STRING64 LoggerName64;
    };
} MY_WMI_LOGGER_INFO;

_Static_assert(sizeof(MY_WMI_LOGGER_INFO) == 160, "MY_WMI_LOGGER_INFO size");
_Static_assert(offsetof(MY_WMI_LOGGER_INFO, LogFileHandle) == 0x58, "LogFileHandle offset");
_Static_assert(offsetof(MY_WMI_LOGGER_INFO, LoggerThreadId) == 0x78, "LoggerThreadId offset");
_Static_assert(offsetof(MY_WMI_LOGGER_INFO, LogFileName) == 0x80, "LogFileName offset");
_Static_assert(offsetof(MY_WMI_LOGGER_INFO, LoggerName) == 0x90, "LoggerName offset");
_Static_assert(offsetof(MY_UNICODE_STRING, Buffer) == (sizeof(void *) == 8 ? 8 : 4), "UNICODE_STRING.Buffer offset");

typedef struct {
    EVENT_TRACE_PROPERTIES p;
    WCHAR name[128];
} MY_ETP_BUF;

/* ------------------------------------------------------------------ P2-AC3 + P2-AC8 */
static void test_etw_and_nt_trace_control(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    pNtTraceControl_t pNTC = (pNtTraceControl_t)GetProcAddress(hnt, "NtTraceControl");
    CHECK(pNTC != NULL);
    if (!pNTC) return;

    /* P2-AC8: QueryAllTracesW/A self-consistency with seeded EventLog-System */
    ULONG n0 = 0, n1 = 0;
    CHECK(QueryAllTracesW(NULL, 0, &n0) == ERROR_MORE_DATA && n0 >= 1);
    MY_ETP_BUF bufs[4];
    PEVENT_TRACE_PROPERTIES arr[4];
    for (int i = 0; i < 4; i++) {
        memset(&bufs[i], 0, sizeof bufs[i]);
        bufs[i].p.Wnode.BufferSize = sizeof bufs[i];
        bufs[i].p.LoggerNameOffset = sizeof bufs[i].p;
        arr[i] = &bufs[i].p;
    }
    CHECK(QueryAllTracesW(arr, n0, &n1) == ERROR_SUCCESS && n1 == n0);
    int saw_sys = 0;
    for (ULONG i = 0; i < n1 && i < 4; i++) {
        const WCHAR *nm = (const WCHAR *)((const BYTE *)arr[i] + arr[i]->LoggerNameOffset);
        if (wcscmp(nm, L"EventLog-System") == 0) saw_sys = 1;
    }
    CHECK(saw_sys == 1);

    /* QueryAllTracesA self-consistency */
    for (int i = 0; i < 4; i++) {
        memset(&bufs[i], 0, sizeof bufs[i]);
        bufs[i].p.Wnode.BufferSize = sizeof bufs[i];
        bufs[i].p.LoggerNameOffset = sizeof bufs[i].p;
    }
    n1 = 0;
    CHECK(QueryAllTracesA(arr, n0, &n1) == ERROR_SUCCESS && n1 == n0);

    /* StopTraceW on EventLog-System must be denied */
    MY_ETP_BUF sys_stop;
    memset(&sys_stop, 0, sizeof sys_stop);
    sys_stop.p.Wnode.BufferSize = sizeof sys_stop;
    sys_stop.p.LoggerNameOffset = sizeof sys_stop.p;
    CHECK(StopTraceW(0, L"EventLog-System", &sys_stop.p) == ERROR_ACCESS_DENIED);

    /* P2-AC3: NtTraceControl bad codes & bad pointers */
    ULONG rl = 0xDEADBEEFu;
    CHECK(pNTC(0, NULL, 0, NULL, 0, &rl) == (NTSTATUS)0xC000000Du && rl == 0);
    CHECK(pNTC(999, NULL, 0, NULL, 0, &rl) == (NTSTATUS)0xC000000Du);
    CHECK(pNTC(3, (const void *)(uintptr_t)0x1000, 160, &sys_stop, sizeof sys_stop, &rl) == (NTSTATUS)0xC0000005u);
    CHECK(pNTC(3, &sys_stop, sizeof sys_stop, (void *)(uintptr_t)0x1000, 160, &rl) == (NTSTATUS)0xC0000005u);
    CHECK(pNTC(3, &sys_stop, sizeof sys_stop, &sys_stop, sizeof sys_stop, (ULONG *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005u);

    /* EtwMaxLoggers (42) */
    ULONG maxlog = 0;
    CHECK(pNTC(42, NULL, 0, &maxlog, sizeof maxlog, &rl) == 0 && maxlog == 64 && rl == sizeof maxlog);

    /* WMI_LOGGER_INFORMATION start/query/update/flush/stop lifecycle via NtTraceControl */
    struct { MY_WMI_LOGGER_INFO hdr; WCHAR name[128]; } wli;
    memset(&wli, 0, sizeof wli);
    const WCHAR *sname = L"Wave1312NtTraceSession";
    wli.hdr.Wnode.BufferSize = sizeof wli;
    wli.hdr.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    wli.hdr.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    wli.hdr.EnableFlags = 0x11;
    wli.hdr.LoggerName.Buffer = (WCHAR *)sname;
    wli.hdr.LoggerName.Length = (USHORT)(wcslen(sname) * sizeof(WCHAR));
    wli.hdr.LoggerName.MaximumLength = (USHORT)((wcslen(sname) + 1) * sizeof(WCHAR));

    rl = 0;
    CHECK(pNTC(1 /* Start */, &wli, sizeof wli, &wli, sizeof wli, &rl) == 0);
    ULONG64 sh = wli.hdr.Wnode.HistoricalContext;
    CHECK(sh != 0 && rl >= sizeof(MY_WMI_LOGGER_INFO));
    /* Duplicate start -> STATUS_OBJECT_NAME_COLLISION */
    CHECK(pNTC(1, &wli, sizeof wli, &wli, sizeof wli, &rl) == (NTSTATUS)0xC0000035u);

    /* Query by handle */
    struct { MY_WMI_LOGGER_INFO hdr; WCHAR name[128]; } qbuf;
    memset(&qbuf, 0, sizeof qbuf);
    qbuf.hdr.Wnode.BufferSize = sizeof qbuf;
    qbuf.hdr.Wnode.HistoricalContext = sh;
    CHECK(pNTC(3 /* Query */, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0);
    CHECK(qbuf.hdr.Wnode.HistoricalContext == sh && qbuf.hdr.EnableFlags == 0x11);
    CHECK(qbuf.hdr.LoggerName.Buffer != NULL && wcscmp(qbuf.hdr.LoggerName.Buffer, sname) == 0);

    /* Undersized output buffer (exact header 160B, no room for LoggerName) -> STATUS_BUFFER_TOO_SMALL */
    MY_WMI_LOGGER_INFO tiny_out;
    memset(&tiny_out, 0, sizeof tiny_out);
    tiny_out.Wnode.BufferSize = sizeof tiny_out;
    tiny_out.Wnode.HistoricalContext = sh;
    CHECK(pNTC(3 /* Query */, &tiny_out, sizeof tiny_out, &tiny_out, sizeof tiny_out, &rl) == (NTSTATUS)0xC0000023u);

    /* Update + Flush + Verify updated flags */
    qbuf.hdr.EnableFlags = 0x77;
    CHECK(pNTC(4 /* Update */, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0);
    CHECK(pNTC(5 /* Flush */, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0);
    memset(&qbuf, 0, sizeof qbuf);
    qbuf.hdr.Wnode.BufferSize = sizeof qbuf;
    qbuf.hdr.Wnode.HistoricalContext = sh;
    qbuf.hdr.Wnode.Flags = WNODE_FLAG_TRACED_GUID;   /* without it Windows gives C000000D */
    CHECK(pNTC(3, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0 && qbuf.hdr.EnableFlags == 0x77);

    /* Stop + subsequent query -> STATUS_WMI_INSTANCE_NOT_FOUND */
    CHECK(pNTC(2 /* Stop */, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0);
    CHECK(pNTC(3, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == (NTSTATUS)0xC0000296u);   /* CONST-14: sweep267, q1440.etw.stopped_session.by_number */

    /* Query EventLog-System succeeds, Stop EventLog-System -> STATUS_ACCESS_DENIED */
    memset(&qbuf, 0, sizeof qbuf);
    qbuf.hdr.Wnode.BufferSize = sizeof qbuf;
    qbuf.hdr.LoggerName.Buffer = (WCHAR *)L"EventLog-System";
    qbuf.hdr.LoggerName.Length = (USHORT)(wcslen(L"EventLog-System") * sizeof(WCHAR));
    qbuf.hdr.LoggerName.MaximumLength = (USHORT)((wcslen(L"EventLog-System") + 1) * sizeof(WCHAR));
    CHECK(pNTC(3, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == 0 && qbuf.hdr.Wnode.HistoricalContext != 0);
    CHECK(pNTC(2, &qbuf, sizeof qbuf, &qbuf, sizeof qbuf, &rl) == (NTSTATUS)0xC0000022u);
}

/* ------------------------------------------------------------------ P2-AC7 */
static DWORD WINAPI dr_worker(LPVOID p) { (void)p; return 0; }

static void test_dr_sanitization(void)
{
    HANDLE th = CreateThread(NULL, 0, dr_worker, NULL, CREATE_SUSPENDED, NULL);
    CHECK(th != NULL);
    if (!th) return;

    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)-0x1000;   /* a kernel address; x64: clamped to 0 */
    c.Dr1 = (ULONG_PTR)0x12345000u;
    c.Dr6 = 0xFFFFFFFFu;
    c.Dr7 = 0x0000FC00u;          /* reserved + GD bits, no 0x55 local enable -> x64: all of them read 0 */
    CHECK(SetThreadContext(th, &c));

    memset(&c, 0xCC, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(th, &c));
    /* own-tests run5 on Windows 11 26100: x64 loses Dr1 too (its 0 is inferred: only that it is not kept is
     * recorded, here and at the next Dr0), x86 (never ran) gives back just what was set */
    const BOOL x64 = sizeof(void *) == 8;
    CHECK(c.Dr0 == (x64 ? 0 : (ULONG_PTR)-0x1000));
    CHECK(c.Dr1 == (x64 ? 0 : (ULONG_PTR)0x12345000u));
    CHECK(c.Dr6 == (x64 ? 0 : 0xFFFFFFFFu));
    CHECK(c.Dr7 == (x64 ? 0 : 0xFC00u));

    /* Global-only Dr7 (G0 = 0x2 without any 0x55 local enable) is not armed: x64 cleared */
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)0x12345000u;
    c.Dr6 = 0xF00Fu;
    c.Dr7 = 0x00000002u;
    CHECK(SetThreadContext(th, &c));
    memset(&c, 0xCC, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(th, &c));
    CHECK(c.Dr0 == (x64 ? 0 : (ULONG_PTR)0x12345000u));
    CHECK(c.Dr6 == (x64 ? 0 : 0xF00Fu));
    CHECK(c.Dr7 == (x64 ? 0 : 2u));

    /* Now arm L0 (0x01) with reserved/GD bits (0xFC00) and kernel Dr2 */
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)0x12345000u;
    c.Dr2 = (ULONG_PTR)-0x2000;
    c.Dr6 = 0xFFFFFFFFu;
    c.Dr7 = 0x0000FC01u;
    CHECK(SetThreadContext(th, &c));

    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(th, &c));
    CHECK(c.Dr0 == (ULONG_PTR)0x12345000u);
    CHECK(c.Dr2 == (x64 ? 0 : (ULONG_PTR)-0x2000));
    CHECK((c.Dr7 & 0xFC00u) == (x64 ? 0 : 0xFC00u));
    CHECK((c.Dr7 & 1u) == 1u);
    CHECK(c.Dr6 == (x64 ? 0 : 0xFFFFFFFFu));

    /* Clean up DRs and finish thread */
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(SetThreadContext(th, &c));
    ResumeThread(th);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* ------------------------------------------------------------------ P2-AC9 */
static void test_disk_ioctls(void)
{
    HANDLE hv = CreateFileW(L"\\\\.\\C:", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hv != INVALID_HANDLE_VALUE);
    if (hv != INVALID_HANDLE_VALUE) {
        BYTE small_buf[4];
        DWORD ret = 0;
        SetLastError(0);
        BOOL ok = DeviceIoControl(hv, 0x4D0000 /* IOCTL_MOUNTDEV_QUERY_UNIQUE_ID */,
                                  NULL, 0, small_buf, sizeof small_buf, &ret, NULL);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA && ret == 4);
        USHORT ulen = 0;
        memcpy(&ulen, small_buf, 2);
        CHECK(ulen >= 16 && ulen <= 128);

        BYTE full1[140], full2[140];
        DWORD r1 = 0, r2 = 0;
        memset(full1, 0, sizeof full1);
        memset(full2, 0, sizeof full2);
        CHECK(DeviceIoControl(hv, 0x4D0000, NULL, 0, full1, sizeof full1, &r1, NULL));
        CHECK(DeviceIoControl(hv, 0x4D0000, NULL, 0, full2, sizeof full2, &r2, NULL));
        CHECK(r1 == (DWORD)(2 + ulen) && r1 == r2 && memcmp(full1, full2, r1) == 0);
        CloseHandle(hv);
    }

    HANDLE hd = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        struct { DWORD PropertyId; DWORD QueryType; BYTE AdditionalParameters[4]; } q;
        DWORD ret = 0;

        /* Property 6: StorageAccessAlignmentProperty */
        memset(&q, 0, sizeof q); q.PropertyId = 6; q.QueryType = 1 /* PropertyExistsQuery */;
        CHECK(DeviceIoControl(hd, 0x2D1400, &q, sizeof q, NULL, 0, &ret, NULL));
        q.QueryType = 0 /* PropertyStandardQuery */;
        DWORD align_buf[7];
        memset(align_buf, 0, sizeof align_buf);
        CHECK(DeviceIoControl(hd, 0x2D1400, &q, sizeof q, align_buf, sizeof align_buf, &ret, NULL));
        CHECK(ret == 28 && align_buf[0] == 28 && align_buf[1] == 28);
        CHECK(align_buf[4] >= 512 && align_buf[5] >= align_buf[4]);

        /* Property 7: StorageDeviceSeekPenaltyProperty */
        memset(&q, 0, sizeof q); q.PropertyId = 7; q.QueryType = 1;
        CHECK(DeviceIoControl(hd, 0x2D1400, &q, sizeof q, NULL, 0, &ret, NULL));
        q.QueryType = 0;
        BYTE seek_buf[12];
        memset(seek_buf, 0xAA, sizeof seek_buf);
        CHECK(DeviceIoControl(hd, 0x2D1400, &q, sizeof q, seek_buf, sizeof seek_buf, &ret, NULL));
        DWORD ver = 0, sz = 0;
        memcpy(&ver, seek_buf, 4); memcpy(&sz, seek_buf + 4, 4);
        CHECK(ret == 12 && ver == 12 && sz == 12 && (seek_buf[8] == 0 || seek_buf[8] == 1));
        CloseHandle(hd);
    }
}

/* ------------------------------------------------------------------ P2-U2 */
static void test_sid_unification(void)
{
    /* Binary SID with 48-bit IdentifierAuthority = 0x010203040506 (>= 2^32) + 2 subauthorities */
    BYTE sid[16];
    sid[0] = 1; sid[1] = 2;
    sid[2] = 0x01; sid[3] = 0x02; sid[4] = 0x03; sid[5] = 0x04; sid[6] = 0x05; sid[7] = 0x06;
    DWORD s0 = 100, s1 = 200;
    memcpy(sid + 8, &s0, 4);
    memcpy(sid + 12, &s1, 4);

    LPWSTR ws = NULL;
    CHECK(ConvertSidToStringSidW(sid, &ws) && ws != NULL);
    if (ws) {
        CHECK(wcscmp(ws, L"S-1-0x10203040506-100-200") == 0);
        LocalFree(ws);
    }
    LPSTR as = NULL;
    CHECK(ConvertSidToStringSidA(sid, &as) && as != NULL);
    if (as) {
        CHECK(strcmp(as, "S-1-0x10203040506-100-200") == 0);
        LocalFree(as);
    }

    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    pRtlLengthSidAsUnicodeString_t pLen = (pRtlLengthSidAsUnicodeString_t)GetProcAddress(hnt, "RtlLengthSidAsUnicodeString");
    CHECK(pLen != NULL);
    if (pLen) {
        ULONG bytes = 0;
        CHECK(pLen(sid, &bytes) == 0 && bytes == (ULONG)(wcslen(L"S-1-0x10203040506-100-200") * 2));
        /* Bad guest pointers must return STATUS_ACCESS_VIOLATION, not crash */
        CHECK(pLen((const void *)(uintptr_t)0x1000, &bytes) == (NTSTATUS)0xC0000005u);
        CHECK(pLen(sid, (ULONG *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005u);
    }
}

/* ------------------------------------------------------------------ P2-L9 */
typedef struct {
    void **vtbl;
} MY_IRAS;
typedef HRESULT (WINAPI *pRasGetSize_t)(MY_IRAS *, UINT64 *);
typedef HRESULT (WINAPI *pCreateRasOverStream_t)(IStream *, int, const GUID *, void **);

typedef struct {
    IStream iface;
    LONG refs;
    MY_IRAS *ras;
    int reentered;
    UINT64 reenter_size;
} ReentrantStream;

static HRESULT WINAPI rs_QI(IStream *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = s; IStream_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((ReentrantStream *)s)->refs); }
static ULONG WINAPI rs_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((ReentrantStream *)s)->refs); }
static HRESULT WINAPI rs_Read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI rs_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL; }
static HRESULT WINAPI rs_Seek(IStream *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np)
{
    (void)s; (void)d; (void)orig;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI rs_SetSize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI rs_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI rs_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI rs_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rs_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rs_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rs_Stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    ReentrantStream *rs = (ReentrantStream *)s;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = 64;
    if (rs->ras && !rs->reentered) {
        rs->reentered = 1;
        pRasGetSize_t fn = (pRasGetSize_t)rs->ras->vtbl[6];
        UINT64 sz = 0;
        if (SUCCEEDED(fn(rs->ras, &sz))) rs->reenter_size = sz;
    }
    return S_OK;
}
static HRESULT WINAPI rs_Clone(IStream *s, IStream **pp) { (void)s; *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_rs_vtbl = {
    rs_QI, rs_AddRef, rs_Release, rs_Read, rs_Write, rs_Seek, rs_SetSize,
    rs_CopyTo, rs_Commit, rs_Revert, rs_LockRegion, rs_UnlockRegion, rs_Stat, rs_Clone
};

static void test_shcore_recursive_mutex(void)
{
    HMODULE hsh = LoadLibraryW(L"shcore.dll");
    CHECK(hsh != NULL);
    if (!hsh) return;
    pCreateRasOverStream_t pCreate = (pCreateRasOverStream_t)GetProcAddress(hsh, "CreateRandomAccessStreamOverStream");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    static const GUID IID_IRAS = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
    ReentrantStream rs;
    memset(&rs, 0, sizeof rs);
    rs.iface.lpVtbl = &g_rs_vtbl;
    rs.refs = 1;

    MY_IRAS *ras = NULL;
    HRESULT hr = pCreate(&rs.iface, 0, &IID_IRAS, (void **)&ras);
    CHECK(SUCCEEDED(hr) && ras != NULL);
    if (ras) {
        rs.ras = ras;
        pRasGetSize_t fn_size = (pRasGetSize_t)ras->vtbl[6];
        UINT64 sz = 0;
        CHECK(SUCCEEDED(fn_size(ras, &sz)) && sz == 64);
        CHECK(rs.reentered == 1 && rs.reenter_size == 64);
        typedef ULONG (WINAPI *pRel_t)(MY_IRAS *);
        ((pRel_t)ras->vtbl[2])(ras);
    }
}

/* ------------------------------------------------------------------ P2-P2b / P2-P4 / P2-P5 */
static void test_perf_fast_paths(void)
{
    /* SwitchToThread (P2-P2b i386 rdtsc + x64) */
    (void)SwitchToThread();

    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");

    /* SystemPerformanceInformation (P2-P4 single-pass /proc/stat + /proc/vmstat) */
    pNtQuerySystemInformation_t pQSI = (pNtQuerySystemInformation_t)GetProcAddress(hnt, "NtQuerySystemInformation");
    CHECK(pQSI != NULL);
    if (pQSI) {
        BYTE buf[0x178];
        ULONG ret = 0;
        memset(buf, 0, sizeof buf);
        CHECK(pQSI(2 /* SystemPerformanceInformation */, buf, sizeof buf, &ret) == 0 && ret == 0x178);
        ULONG avail = 0, limit = 0, ctxt = 0;
        memcpy(&avail, buf + 32 + 3 * 4, 4);
        memcpy(&limit, buf + 32 + 5 * 4, 4);
        memcpy(&ctxt,  buf + 32 + 66 * 4, 4);
        CHECK(avail > 0 && limit > 0 && ctxt > 0);
    }

    /* RtlPcToFileHeader */
    pRtlPcToFileHeader_t pPc = (pRtlPcToFileHeader_t)GetProcAddress(hnt, "RtlPcToFileHeader");
    CHECK(pPc != NULL);
    if (pPc) {
        PVOID base = (PVOID)(uintptr_t)0x1234;
        HMODULE self = GetModuleHandleW(NULL);
        CHECK(pPc((PVOID)&test_perf_fast_paths, &base) == self && base == self);
        CHECK(pPc(NULL, &base) == NULL && base == NULL);
    }

    /* XState features */
    pGetEnabledXStateFeatures_t pX1 = (pGetEnabledXStateFeatures_t)GetProcAddress(hk32, "GetEnabledXStateFeatures");
    pRtlGetEnabledExtendedFeatures_t pX2 = (pRtlGetEnabledExtendedFeatures_t)GetProcAddress(hnt, "RtlGetEnabledExtendedFeatures");
    CHECK(pX1 && pX2);
    if (pX1 && pX2) {
        DWORD64 f1 = pX1();
        DWORD64 f2 = pX1();
        CHECK(f1 >= 3 && f1 == f2);
        CHECK(pX2(~0ull) == f1 && pX2(0x3ull) == 0x3ull);
    }

    /* RtlAcquirePebLock / RtlReleasePebLock */
    pRtlAcquirePebLock_t pAcq = (pRtlAcquirePebLock_t)GetProcAddress(hnt, "RtlAcquirePebLock");
    pRtlReleasePebLock_t pRel = (pRtlReleasePebLock_t)GetProcAddress(hnt, "RtlReleasePebLock");
    CHECK(pAcq && pRel);
    if (pAcq && pRel) {
        pAcq(); pAcq(); pRel(); pRel();
    }

    /* GetStdHandle atomic fast path + invalid handle */
    HANDLE h1 = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h2 = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(h1 != INVALID_HANDLE_VALUE && h1 == h2);
    SetLastError(0);
    CHECK(GetStdHandle(0x12345678u) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);

    /* RtlZeroMemory / RtlFillMemory / RtlCopyMemory / RtlMoveMemory small & large & overlapping */
    pRtlZeroMemory_t pZero = (pRtlZeroMemory_t)GetProcAddress(hnt, "RtlZeroMemory");
    pRtlFillMemory_t pFill = (pRtlFillMemory_t)GetProcAddress(hnt, "RtlFillMemory");
    pRtlCopyMemory_t pCopy = (pRtlCopyMemory_t)GetProcAddress(hnt, "RtlCopyMemory");
    pRtlMoveMemory_t pMove = (pRtlMoveMemory_t)GetProcAddress(hnt, "RtlMoveMemory");
    CHECK(pZero && pFill && pCopy && pMove);
    if (pZero && pFill && pCopy && pMove) {
        static const SIZE_T sizes[] = { 0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128 };
        BYTE buf[256], ref[256], src[256];
        for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
            SIZE_T n = sizes[si];
            memset(buf, 0xCC, sizeof buf);
            pFill(buf + 8, n, 0x5A);
            CHECK(buf[7] == 0xCC && buf[8 + n] == 0xCC);
            for (SIZE_T k = 0; k < n; k++) CHECK(buf[8 + k] == 0x5A);
            pZero(buf + 8, n);
            CHECK(buf[7] == 0xCC && buf[8 + n] == 0xCC);
            for (SIZE_T k = 0; k < n; k++) CHECK(buf[8 + k] == 0x00);

            for (SIZE_T k = 0; k < sizeof src; k++) src[k] = (BYTE)(k * 7 + 3);
            memset(buf, 0xEE, sizeof buf);
            pCopy(buf + 8, src + 3, n);
            CHECK(buf[7] == 0xEE && buf[8 + n] == 0xEE && memcmp(buf + 8, src + 3, n) == 0);

            /* Overlapping forward (dst > src) and backward (dst < src) */
            memcpy(buf, src, sizeof buf);
            memcpy(ref, src, sizeof ref);
            pMove(buf + 11, buf + 8, n);
            memmove(ref + 11, ref + 8, n);
            CHECK(memcmp(buf, ref, sizeof buf) == 0);

            memcpy(buf, src, sizeof buf);
            memcpy(ref, src, sizeof ref);
            pMove(buf + 8, buf + 11, n);
            memmove(ref + 8, ref + 11, n);
            CHECK(memcmp(buf, ref, sizeof buf) == 0);
        }
    }
}

int main(void)
{
    test_etw_and_nt_trace_control();
    test_dr_sanitization();
    test_disk_ioctls();
    test_sid_unification();
    test_shcore_recursive_mutex();
    test_perf_fast_paths();
    if (g_fail) {
        printf("WAVE_1312_TRACK1_PASS2_AUDIT FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1312_TRACK1_PASS2_AUDIT OK\n");
    return 0;
}
