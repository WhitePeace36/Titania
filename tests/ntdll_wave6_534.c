/*
 * Topic 534: ntdll.dll Wave 6 (64 non-syscall exports across CSRSS Client,
 * RtlMemoryStream, RtlPropertySet, RtlRXact, and legacy NtGetPlugPlayEvent/ZwGetPlugPlayEvent).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                   ((NTSTATUS)0x00000000)
#endif
#define STATUS_RXACT_STATE_CREATED       ((NTSTATUS)0x4000000A)
#define STATUS_NOT_IMPLEMENTED           ((NTSTATUS)0xC0000002)
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION          ((NTSTATUS)0xC0000005)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE            ((NTSTATUS)0xC0000008)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000D)
#endif
#define STATUS_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023)
#define STATUS_PORT_CONNECTION_REFUSED   ((NTSTATUS)0xC0000041)
#define STATUS_NOT_SUPPORTED             ((NTSTATUS)0xC00000BB)
#define STATUS_RXACT_INVALID_STATE       ((NTSTATUS)0xC000011B)
#ifndef STATUS_DATATYPE_MISALIGNMENT
#define STATUS_DATATYPE_MISALIGNMENT     ((NTSTATUS)0x80000002)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION      ((NTSTATUS)0x80000001)
#endif

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { USHORT Length, MaximumLength; PSTR Buffer; } ASTR;

/* ================================================================== ABI Structs */

typedef struct CSR_CAPTURE_BUFFER_T {
    ULONG Size;
    struct CSR_CAPTURE_BUFFER_T *PreviousCaptureBuffer;
    ULONG PointerCount;
    void *BufferEnd;
    ULONG_PTR PointerOffsetsArray[1];
} CSR_CAPTURE_BUFFER_T;

typedef struct {
    USHORT DataLength, TotalLength, Type, DataInfoOffset;
    void *UniqueProcess;
    void *UniqueThread;
    ULONG MessageId;
    ULONG_PTR ClientViewSize;
} CSR_PORT_MESSAGE_T;

typedef struct {
    CSR_PORT_MESSAGE_T Header;
    CSR_CAPTURE_BUFFER_T *CaptureBuffer;
    ULONG ApiNumber;
    NTSTATUS ReturnValue;
    ULONG Reserved;
} CSR_API_MSG_T;

typedef struct STATSTG_T {
    WCHAR *pwcsName;
    DWORD type;
    ULONGLONG cbSize;
    FILETIME mtime;
    FILETIME ctime;
    FILETIME atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits;
    DWORD reserved;
} STATSTG_T;

struct IStreamT;
typedef struct IStreamVtblT {
    HRESULT (WINAPI *QueryInterface)(struct IStreamT *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct IStreamT *);
    ULONG   (WINAPI *Release)(struct IStreamT *);
    HRESULT (WINAPI *Read)(struct IStreamT *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct IStreamT *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct IStreamT *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(struct IStreamT *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(struct IStreamT *, struct IStreamT *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(struct IStreamT *, DWORD);
    HRESULT (WINAPI *Revert)(struct IStreamT *);
    HRESULT (WINAPI *LockRegion)(struct IStreamT *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(struct IStreamT *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(struct IStreamT *, STATSTG_T *, DWORD);
    HRESULT (WINAPI *Clone)(struct IStreamT *, struct IStreamT **);
} IStreamVtblT;

typedef struct IStreamT {
    const IStreamVtblT *lpVtbl;
} IStreamT;

typedef struct RTL_MEMORY_STREAM_T RTL_MEMORY_STREAM_T;
typedef void (WINAPI *MEMSTREAM_FINAL_RELEASE_FN)(RTL_MEMORY_STREAM_T *);

struct RTL_MEMORY_STREAM_T {
    const IStreamVtblT *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    MEMSTREAM_FINAL_RELEASE_FN FinalRelease;
    HANDLE ProcessHandle;
};

typedef struct {
    DWORD dwType;
    BYTE rgb[1];
} SPV_T;

typedef struct {
    USHORT vt, r1, r2, r3;
    union {
        char cVal;
        BYTE bVal;
        short iVal;
        USHORT uiVal;
        LONG lVal;
        ULONG ulVal;
        LONGLONG hVal;
        ULONGLONG uhVal;
        char *pszVal;
        WCHAR *pwszVal;
        GUID *puuid;
        struct { ULONG cb; BYTE *p; } blob;
    };
} PV_T;

typedef struct {
    ULONG ulKind;
    union {
        ULONG propid;
        WCHAR *lpwstr;
    };
} PROPSPEC_T;

typedef struct {
    WCHAR *lpwstrName;
    ULONG propid;
    USHORT vt;
} STATPROPSTG_T;

typedef struct {
    GUID fmtid;
    GUID clsid;
    DWORD grfFlags;
    FILETIME mtime;
    FILETIME ctime;
    FILETIME atime;
    DWORD dwOSVersion;
} STATPROPSETSTG_T;

typedef struct {
    ULONG OperationCount;
    ULONG LogSize;
    ULONG LogSizeInUse;
} RTL_RXACT_LOG_T;

typedef struct {
    HANDLE RootRegistryKey;
    HANDLE RXactKey;
    BOOLEAN HandlesValid;
    RTL_RXACT_LOG_T *RXactLog;
    ULONG KeyCount;
    HANDLE *KeyHandles;
} RTL_RXACT_CONTEXT_T;

/* ================================================================== VEH helper for CsrProbeFor* */

static jmp_buf g_probe_jmp;
static volatile LONG g_probe_caught = 0;
static volatile DWORD g_probe_code = 0;
static volatile ULONG_PTR g_probe_rw = 99;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == (DWORD)STATUS_ACCESS_VIOLATION || code == (DWORD)STATUS_DATATYPE_MISALIGNMENT ||
        code == (DWORD)STATUS_GUARD_PAGE_VIOLATION) {
        g_probe_caught = 1;
        g_probe_code = code;
        g_probe_rw = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
        longjmp(g_probe_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== Custom sink IStream for CopyTo */

typedef struct {
    const IStreamVtblT *lpVtbl;
    BYTE buf[256];
    ULONG pos;
} SinkStream;

static HRESULT WINAPI sink_qi(IStreamT *t, const GUID *r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI sink_ar(IStreamT *t) { (void)t; return 1; }
static HRESULT WINAPI sink_rd(IStreamT *t, void *p, ULONG c, ULONG *g) { (void)t; (void)p; (void)c; if (g) *g = 0; return E_NOTIMPL; }
static HRESULT WINAPI sink_wr(IStreamT *t, const void *p, ULONG c, ULONG *w)
{
    SinkStream *s = (SinkStream *)t;
    ULONG avail = sizeof(s->buf) - s->pos;
    ULONG n = c < avail ? c : avail;
    if (n) memcpy(s->buf + s->pos, p, n);
    s->pos += n;
    if (w) *w = n;
    return S_OK;
}
static HRESULT WINAPI sink_sk(IStreamT *t, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *r) { (void)t; (void)m; (void)o; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI sink_ss(IStreamT *t, ULARGE_INTEGER n) { (void)t; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sink_ct(IStreamT *t, IStreamT *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)t; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI sink_cm(IStreamT *t, DWORD f) { (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI sink_rv(IStreamT *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI sink_lk(IStreamT *t, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)t; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI sink_st(IStreamT *t, STATSTG_T *s, DWORD f) { (void)t; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI sink_cl(IStreamT *t, IStreamT **o) { (void)t; (void)o; return E_NOTIMPL; }

static const IStreamVtblT g_sink_vtbl = {
    sink_qi, sink_ar, sink_ar, sink_rd, sink_wr, sink_sk, sink_ss, sink_ct, sink_cm, sink_rv, sink_lk, sink_lk, sink_st, sink_cl
};

/* ================================================================== Custom PMemoryAllocator */

struct GuestAlloc;
typedef struct {
    void *(WINAPI *Allocate)(struct GuestAlloc *This, ULONG cb);
    void  (WINAPI *Free)(struct GuestAlloc *This, void *p);
} GuestAllocVtbl;

typedef struct GuestAlloc {
    const GuestAllocVtbl *lpVtbl;
    int alloc_calls;
} GuestAlloc;

static void *WINAPI guest_alloc(GuestAlloc *This, ULONG cb)
{
    This->alloc_calls++;
    return malloc(cb ? cb : 1);
}
static void WINAPI guest_free(GuestAlloc *This, void *p)
{
    (void)This;
    free(p);
}
static const GuestAllocVtbl g_guest_alloc_vtbl = { guest_alloc, guest_free };

static volatile int g_custom_final_release_hits = 0;
static void WINAPI custom_final_release(RTL_MEMORY_STREAM_T *s)
{
    (void)s;
    g_custom_final_release_hits++;
}

/* ================================================================== Tests */

static void test_all_exports_resolve(HMODULE ntdll)
{
    static const char *const names[] = {
        /* CSRSS Client (20 + existing CsrGetProcessId) */
        "CsrAllocateCaptureBuffer", "CsrAllocateCapturePointer", "CsrAllocateMessagePointer",
        "CsrCaptureMessageBuffer", "CsrCaptureMessageMultiUnicodeStringsInPlace",
        "CsrCaptureMessageString", "CsrCaptureTimeout", "CsrClientCallServer",
        "CsrClientConnectToServer", "CsrClientMaxMessage", "CsrClientSendMessage",
        "CsrClientThreadConnect", "CsrFreeCaptureBuffer", "CsrGetProcessId",
        "CsrIdentifyAlertableThread", "CsrNewThread", "CsrProbeForRead",
        "CsrProbeForWrite", "CsrSetPriorityClass", "CsrVerifyRegion",
        "CsrpProcessCallbackRequest",
        /* RtlMemoryStream (19) */
        "RtlInitMemoryStream", "RtlInitOutOfProcessMemoryStream",
        "RtlFinalReleaseOutOfProcessMemoryStream", "RtlQueryInterfaceMemoryStream",
        "RtlAddRefMemoryStream", "RtlReleaseMemoryStream", "RtlReadMemoryStream",
        "RtlReadOutOfProcessMemoryStream", "RtlWriteMemoryStream", "RtlSeekMemoryStream",
        "RtlSetMemoryStreamSize", "RtlCopyMemoryStreamTo", "RtlCopyOutOfProcessMemoryStreamTo",
        "RtlCommitMemoryStream", "RtlRevertMemoryStream", "RtlLockMemoryStreamRegion",
        "RtlUnlockMemoryStreamRegion", "RtlStatMemoryStream", "RtlCloneMemoryStream",
        /* RtlPropertySet (16) */
        "PropertyLengthAsVariant", "RtlClosePropertySet", "RtlConvertPropertyToVariant",
        "RtlConvertVariantToProperty", "RtlCreatePropertySet", "RtlEnumerateProperties",
        "RtlFlushPropertySet", "RtlGuidToPropertySetName", "RtlPropertySetNameToGuid",
        "RtlQueryProperties", "RtlQueryPropertyNames", "RtlQueryPropertySet",
        "RtlSetProperties", "RtlSetPropertyClassId", "RtlSetPropertyNames",
        "RtlSetPropertySetClassId",
        /* RtlRXact (7) */
        "RtlAbortRXact", "RtlAddActionToRXact", "RtlAddAttributeActionToRXact",
        "RtlApplyRXact", "RtlApplyRXactNoFlush", "RtlInitializeRXact", "RtlStartRXact",
        /* Legacy PlugPlay (1 — non-syscall; no Zw* alias so Zw* stays strictly the 474 Win10 syscalls) */
        "NtGetPlugPlayEvent"
    };
    size_t n = sizeof(names) / sizeof(names[0]);
    for (size_t i = 0; i < n; i++) {
        FARPROC fp = GetProcAddress(ntdll, names[i]);
        CHECK(fp != NULL, "missing ntdll export: %s", names[i]);
    }
}

static void test_csr(HMODULE ntdll)
{
    CHECK(sizeof(CSR_CAPTURE_BUFFER_T) == (sizeof(void *) == 8 ? 0x28 : 0x14), "CSR_CAPTURE_BUFFER size");
    CHECK(offsetof(CSR_CAPTURE_BUFFER_T, PointerOffsetsArray) == (sizeof(void *) == 8 ? 0x20 : 0x10), "CSR_CAPTURE_BUFFER offset");

    typedef CSR_CAPTURE_BUFFER_T *(WINAPI *alloc_buf_t)(ULONG, ULONG);
    typedef void (WINAPI *free_buf_t)(CSR_CAPTURE_BUFFER_T *);
    typedef ULONG (WINAPI *alloc_ptr_t)(CSR_CAPTURE_BUFFER_T *, ULONG, void **);
    typedef void (WINAPI *cap_buf_t)(CSR_CAPTURE_BUFFER_T *, const void *, ULONG, void **);
    typedef void (WINAPI *cap_str_t)(CSR_CAPTURE_BUFFER_T *, const char *, ULONG, ULONG, ASTR *);
    typedef NTSTATUS (WINAPI *cap_multi_t)(CSR_CAPTURE_BUFFER_T **, ULONG, USTR *const *);
    typedef LARGE_INTEGER *(WINAPI *cap_to_t)(ULONG, LARGE_INTEGER *);
    typedef void (WINAPI *probe_r_t)(const void *, ULONG, ULONG);
    typedef void (WINAPI *probe_w_t)(void *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *verify_t)(void *, ULONG);
    typedef NTSTATUS (WINAPI *conn_t)(const WCHAR *, ULONG, void *, ULONG *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *call_t)(CSR_API_MSG_T *, CSR_CAPTURE_BUFFER_T *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *send_t)(CSR_API_MSG_T *, CSR_CAPTURE_BUFFER_T *);
    typedef ULONG (WINAPI *maxmsg_t)(void);
    typedef NTSTATUS (WINAPI *zero_t)(void);
    typedef NTSTATUS (WINAPI *setprio_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *cb_t)(void *);

    alloc_buf_t pAllocBuf = (alloc_buf_t)GetProcAddress(ntdll, "CsrAllocateCaptureBuffer");
    free_buf_t pFreeBuf = (free_buf_t)GetProcAddress(ntdll, "CsrFreeCaptureBuffer");
    alloc_ptr_t pAllocPtr = (alloc_ptr_t)GetProcAddress(ntdll, "CsrAllocateMessagePointer");
    alloc_ptr_t pAllocCapPtr = (alloc_ptr_t)GetProcAddress(ntdll, "CsrAllocateCapturePointer");
    cap_buf_t pCapBuf = (cap_buf_t)GetProcAddress(ntdll, "CsrCaptureMessageBuffer");
    cap_str_t pCapStr = (cap_str_t)GetProcAddress(ntdll, "CsrCaptureMessageString");
    cap_multi_t pCapMulti = (cap_multi_t)GetProcAddress(ntdll, "CsrCaptureMessageMultiUnicodeStringsInPlace");
    cap_to_t pCapTo = (cap_to_t)GetProcAddress(ntdll, "CsrCaptureTimeout");
    probe_r_t pProbeR = (probe_r_t)GetProcAddress(ntdll, "CsrProbeForRead");
    probe_w_t pProbeW = (probe_w_t)GetProcAddress(ntdll, "CsrProbeForWrite");
    verify_t pVerify = (verify_t)GetProcAddress(ntdll, "CsrVerifyRegion");
    conn_t pConn = (conn_t)GetProcAddress(ntdll, "CsrClientConnectToServer");
    call_t pCall = (call_t)GetProcAddress(ntdll, "CsrClientCallServer");
    send_t pSend = (send_t)GetProcAddress(ntdll, "CsrClientSendMessage");
    maxmsg_t pMaxMsg = (maxmsg_t)GetProcAddress(ntdll, "CsrClientMaxMessage");
    zero_t pThrConn = (zero_t)GetProcAddress(ntdll, "CsrClientThreadConnect");
    zero_t pAlert = (zero_t)GetProcAddress(ntdll, "CsrIdentifyAlertableThread");
    zero_t pNewThr = (zero_t)GetProcAddress(ntdll, "CsrNewThread");
    setprio_t pSetPrio = (setprio_t)GetProcAddress(ntdll, "CsrSetPriorityClass");
    cb_t pCb = (cb_t)GetProcAddress(ntdll, "CsrpProcessCallbackRequest");

    /* Capture buffer allocation & overflow rejection */
    CHECK(pAllocBuf(0x200000, 64) == NULL, "CsrAllocateCaptureBuffer huge args rejected");
    CHECK(pAllocBuf(1, 0x80000000u) == NULL, "CsrAllocateCaptureBuffer huge bytes rejected");

    CSR_CAPTURE_BUFFER_T *cb = pAllocBuf(4, 128);
    CHECK(cb != NULL && cb->PointerCount == 0 && cb->Size >= 128, "CsrAllocateCaptureBuffer valid");

    void *p1 = NULL, *p2 = NULL;
    ULONG n1 = pAllocPtr(cb, 5, &p1);
    CHECK(n1 == 8 && p1 != NULL && cb->PointerCount == 1 && cb->PointerOffsetsArray[0] == (ULONG_PTR)&p1,
          "CsrAllocateMessagePointer align4 n1=%lu cnt=%lu", (unsigned long)n1, (unsigned long)cb->PointerCount);

    ULONG n2 = pAllocCapPtr(cb, 10, &p2);
    CHECK(n2 == 12 && p2 != NULL && p2 != p1 && cb->PointerCount == 2, "CsrAllocateCapturePointer");

    void *p_zero = (void *)0x1234;
    CHECK(pAllocPtr(cb, 0, &p_zero) == 0 && p_zero == NULL, "CsrAllocateMessagePointer len=0");

    const char raw[] = "HelloCSR";
    void *p3 = NULL;
    pCapBuf(cb, raw, (ULONG)sizeof(raw), &p3);
    CHECK(p3 != NULL && memcmp(p3, raw, sizeof(raw)) == 0 && cb->PointerCount == 3, "CsrCaptureMessageBuffer");

    ASTR as = { 0, 0, NULL };
    pCapStr(cb, "Wave6", 5, 16, &as);
    CHECK(as.Length == 5 && as.MaximumLength >= 16 && as.Buffer != NULL && strcmp(as.Buffer, "Wave6") == 0,
          "CsrCaptureMessageString len=%u max=%u", as.Length, as.MaximumLength);
    CHECK(cb->PointerCount == 4 && cb->PointerOffsetsArray[3] == (ULONG_PTR)&as.Buffer,
          "PointerCount == 4 and PointerOffsetsArray[3] == &as.Buffer");

    /* Exhausted pointer count must fail cleanly without OOB */
    void *p5 = (void *)0xDEAD;
    CHECK(pAllocPtr(cb, 4, &p5) == 0 && p5 == NULL, "CsrAllocateMessagePointer exhausted");
    pFreeBuf(cb);
    pFreeBuf(NULL);

    /* R1 Major #1: Caller-constructed CSR_CAPTURE_BUFFER with PointerCount == 0xFFFFFFFFu must not wrap/OOB */
    {
        BYTE raw_cb[128];
        memset(raw_cb, 0, sizeof(raw_cb));
        CSR_CAPTURE_BUFFER_T *fake = (CSR_CAPTURE_BUFFER_T *)raw_cb;
        fake->Size = sizeof(raw_cb);
        fake->PointerCount = 0xFFFFFFFFu;
        fake->BufferEnd = raw_cb + 64;
        void *ovf_out = (void *)0xBEEF;
        CHECK(pAllocPtr(fake, 8, &ovf_out) == 0 && ovf_out == NULL && fake->BufferEnd == raw_cb + 64,
              "CsrAllocateMessagePointer PointerCount=0xFFFFFFFF rejected without OOB");
    }

    /* CsrCaptureMessageMultiUnicodeStringsInPlace */
    WCHAR w1[] = L"Alpha", w2[] = L"BetaWave6";
    USTR u1 = { (USHORT)(5 * 2), (USHORT)(6 * 2), w1 };
    USTR u2 = { (USHORT)(9 * 2), (USHORT)(10 * 2), w2 };
    USTR *arr[3] = { &u1, NULL, &u2 };
    CSR_CAPTURE_BUFFER_T *mcb = NULL;
    NTSTATUS st = pCapMulti(&mcb, 3, arr);
    CHECK(st == STATUS_SUCCESS && mcb != NULL, "CsrCaptureMessageMultiUnicodeStringsInPlace st=0x%lx", (unsigned long)st);
    CHECK(u1.Buffer != w1 && wcscmp(u1.Buffer, L"Alpha") == 0, "multi u1 captured");
    CHECK(u2.Buffer != w2 && wcscmp(u2.Buffer, L"BetaWave6") == 0, "multi u2 captured");
    CHECK(mcb->PointerCount == 2 && mcb->PointerOffsetsArray[0] == (ULONG_PTR)&u1.Buffer &&
          mcb->PointerOffsetsArray[1] == (ULONG_PTR)&u2.Buffer, "multi PointerOffsetsArray points at &us->Buffer");
    pFreeBuf(mcb);
    CHECK(pCapMulti(NULL, 1, arr) == STATUS_INVALID_PARAMETER, "multi NULL out");

    /* R1 Major #2: Partial failure in MultiUnicodeStringsInPlace leaves earlier entries unmutated */
    {
        WCHAR okw[] = L"KeepMe";
        USTR ok_u = { (USHORT)(6 * 2), (USHORT)(7 * 2), okw };
        USTR bad_u = { 8, 8, (WCHAR *)(uintptr_t)0x100 };
        USTR *bad_arr[2] = { &ok_u, &bad_u };
        CSR_CAPTURE_BUFFER_T *fail_cb = NULL;
        NTSTATUS fst = pCapMulti(&fail_cb, 2, bad_arr);
        CHECK(fst == STATUS_ACCESS_VIOLATION && fail_cb == NULL && ok_u.Buffer == okw,
              "multi partial failure preserves ok_u.Buffer fst=0x%lx", (unsigned long)fst);
    }

    /* CsrCaptureTimeout */
    LARGE_INTEGER to;
    CHECK(pCapTo(INFINITE, &to) == NULL, "CsrCaptureTimeout INFINITE");
    CHECK(pCapTo(250, &to) == &to && to.QuadPart == -2500000LL, "CsrCaptureTimeout 250ms=%lld", (long long)to.QuadPart);
    CHECK(pCapTo(10, NULL) == NULL, "CsrCaptureTimeout NULL");

    /* CsrProbeForRead / CsrProbeForWrite (valid + SEH fault + misalignment + PAGE_READONLY) */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc RW page");
    pProbeR(page, 64, 4);
    pProbeW(page, 64, 4);
    pProbeR(NULL, 0, 4);
    pProbeW(NULL, 0, 4);
    CHECK(pVerify(page, 64) == STATUS_SUCCESS, "CsrVerifyRegion valid");
    CHECK(pVerify(NULL, 0) == STATUS_SUCCESS, "CsrVerifyRegion len=0");
    CHECK(pVerify(NULL, 16) == STATUS_ACCESS_VIOLATION, "CsrVerifyRegion NULL");

    PVOID vh = AddVectoredExceptionHandler(1, probe_veh);
    CHECK(vh != NULL, "VEH register");

    /* Read fault on NULL */
    g_probe_caught = 0; g_probe_code = 0; g_probe_rw = 99;
    if (setjmp(g_probe_jmp) == 0) pProbeR((const void *)(uintptr_t)0x100, 16, 1);
    CHECK(g_probe_caught == 1 && g_probe_code == (DWORD)STATUS_ACCESS_VIOLATION && g_probe_rw == 0,
          "CsrProbeForRead fault caught=%ld code=0x%lx rw=%lu", (long)g_probe_caught, (unsigned long)g_probe_code, (unsigned long)g_probe_rw);

    /* Write fault on PAGE_READONLY */
    DWORD oldp = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
    pProbeR(page, 64, 4); /* Read on RO page must succeed */
    g_probe_caught = 0; g_probe_code = 0; g_probe_rw = 99;
    if (setjmp(g_probe_jmp) == 0) pProbeW(page, 64, 4);
    CHECK(g_probe_caught == 1 && g_probe_code == (DWORD)STATUS_ACCESS_VIOLATION && g_probe_rw == 1,
          "CsrProbeForWrite RO fault caught=%ld code=0x%lx rw=%lu", (long)g_probe_caught, (unsigned long)g_probe_code, (unsigned long)g_probe_rw);

    /* Misalignment fault */
    g_probe_caught = 0; g_probe_code = 0;
    if (setjmp(g_probe_jmp) == 0) pProbeR((const BYTE *)page + 1, 4, 4);
    CHECK(g_probe_caught == 1 && g_probe_code == (DWORD)STATUS_DATATYPE_MISALIGNMENT,
          "CsrProbeForRead misalign code=0x%lx", (unsigned long)g_probe_code);

    /* R1 Minor #9: PAGE_GUARD in CsrProbeForRead raises STATUS_GUARD_PAGE_VIOLATION */
    CHECK(VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD");
    g_probe_caught = 0; g_probe_code = 0; g_probe_rw = 99;
    if (setjmp(g_probe_jmp) == 0) pProbeR(page, 16, 4);
    CHECK(g_probe_caught == 1 && g_probe_code == (DWORD)STATUS_GUARD_PAGE_VIOLATION && g_probe_rw == 0,
          "CsrProbeForRead GUARD code=0x%lx rw=%lu", (unsigned long)g_probe_code, (unsigned long)g_probe_rw);

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(page, 0, MEM_RELEASE);

    /* Client connection / call / misc */
    BOOLEAN s2s = TRUE;
    ULONG ci_sz = 0;
    st = pConn(L"\\Windows", 1, NULL, &ci_sz, &s2s);
    CHECK(st == STATUS_PORT_CONNECTION_REFUSED && s2s == FALSE, "CsrClientConnectToServer st=0x%lx s2s=%u", (unsigned long)st, s2s);
    CHECK(pConn(NULL, 1, NULL, NULL, NULL) == STATUS_INVALID_PARAMETER, "CsrClientConnectToServer NULL dir");

    CSR_API_MSG_T msg;
    memset(&msg, 0, sizeof(msg));
    CHECK(pCall(&msg, NULL, 0x10001, 0) == STATUS_NOT_SUPPORTED && msg.ReturnValue == STATUS_NOT_SUPPORTED, "CsrClientCallServer");
    CHECK(pCall(NULL, NULL, 0, 0) == STATUS_INVALID_PARAMETER, "CsrClientCallServer NULL");
    CHECK(pSend(&msg, NULL) == STATUS_NOT_SUPPORTED, "CsrClientSendMessage");
    CHECK(pMaxMsg() == 0x10000u, "CsrClientMaxMessage=%lu", (unsigned long)pMaxMsg());
    CHECK(pThrConn() == STATUS_SUCCESS, "CsrClientThreadConnect");
    CHECK(pAlert() == STATUS_SUCCESS, "CsrIdentifyAlertableThread");
    CHECK(pNewThr() == STATUS_SUCCESS, "CsrNewThread");
    CHECK(pCb(NULL) == STATUS_INVALID_PARAMETER && pCb(&msg) == STATUS_NOT_SUPPORTED, "CsrpProcessCallbackRequest");

    /* CsrSetPriorityClass */
    ULONG prio = 0;
    st = pSetPrio(GetCurrentProcess(), &prio);
    CHECK(st == STATUS_SUCCESS && prio > 0, "CsrSetPriorityClass query st=0x%lx prio=%lu", (unsigned long)st, (unsigned long)prio);
    ULONG orig_prio = prio;
    ULONG new_prio = 2; /* NORMAL */
    CHECK(pSetPrio(GetCurrentProcess(), &new_prio) == STATUS_SUCCESS, "CsrSetPriorityClass set");
    /* R1 Minor #10: handle with PROCESS_SET_INFORMATION only still sets priority class */
    {
        HANDLE set_only = NULL;
        if (DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &set_only,
                            PROCESS_SET_INFORMATION, FALSE, 0) && set_only) {
            ULONG sp = 2;
            CHECK(pSetPrio(set_only, &sp) == STATUS_SUCCESS, "CsrSetPriorityClass set-only handle");
            CloseHandle(set_only);
        }
    }
    CHECK(pSetPrio(GetCurrentProcess(), &orig_prio) == STATUS_SUCCESS, "CsrSetPriorityClass restore");
    CHECK(pSetPrio(NULL, &prio) == STATUS_INVALID_HANDLE, "CsrSetPriorityClass NULL handle");
    CHECK(pSetPrio(GetCurrentProcess(), NULL) == STATUS_INVALID_PARAMETER, "CsrSetPriorityClass NULL prio");
}

static void test_memstream(HMODULE ntdll)
{
    CHECK(sizeof(RTL_MEMORY_STREAM_T) == (sizeof(void *) == 8 ? 0x38 : 0x20), "RTL_MEMORY_STREAM size");
    CHECK(offsetof(RTL_MEMORY_STREAM_T, ProcessHandle) == (sizeof(void *) == 8 ? 0x30 : 0x1C), "RTL_MEMORY_STREAM.ProcessHandle");
    CHECK(sizeof(STATSTG_T) == (sizeof(void *) == 8 ? 0x50 : 0x48), "STATSTG size");

    typedef void (WINAPI *init_t)(RTL_MEMORY_STREAM_T *);
    init_t pInit = (init_t)GetProcAddress(ntdll, "RtlInitMemoryStream");
    init_t pInitOop = (init_t)GetProcAddress(ntdll, "RtlInitOutOfProcessMemoryStream");
    init_t pFinalOop = (init_t)GetProcAddress(ntdll, "RtlFinalReleaseOutOfProcessMemoryStream");

    static const BYTE payload[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const ULONG payload_len = (ULONG)(sizeof(payload) - 1);

    RTL_MEMORY_STREAM_T ms;
    pInit(&ms);
    CHECK(ms.Vtbl != NULL && ms.RefCount == 0 && ms.FinalRelease == NULL, "RtlInitMemoryStream");
    CHECK((void *)ms.Vtbl->Read == (void *)GetProcAddress(ntdll, "RtlReadMemoryStream"), "Vtbl->Read == PE export");
    ms.Begin = (BYTE *)payload;
    ms.Current = (BYTE *)payload;
    ms.End = (BYTE *)payload + payload_len;
    ms.FinalRelease = custom_final_release;

    IStreamT *stm = (IStreamT *)&ms;

    /* QueryInterface / AddRef / Release */
    static const GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID iid_seq = { 0x0C733A30, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
    static const GUID iid_stm = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID iid_bad = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB } };

    void *qi_out = NULL;
    CHECK(stm->lpVtbl->QueryInterface(stm, &iid_stm, &qi_out) == S_OK && qi_out == stm && ms.RefCount == 1, "QI IStream");
    CHECK(stm->lpVtbl->QueryInterface(stm, &iid_seq, &qi_out) == S_OK && ms.RefCount == 2, "QI ISequentialStream");
    CHECK(stm->lpVtbl->QueryInterface(stm, &iid_unk, &qi_out) == S_OK && ms.RefCount == 3, "QI IUnknown");
    CHECK(stm->lpVtbl->QueryInterface(stm, &iid_bad, &qi_out) == E_NOINTERFACE && qi_out == NULL, "QI bad IID");
    CHECK(stm->lpVtbl->QueryInterface(stm, &iid_stm, NULL) == E_POINTER, "QI NULL ppv");

    /* Read + Seek + Stat */
    BYTE out[64] = { 0 };
    ULONG got = 0;
    CHECK(stm->lpVtbl->Read(stm, out, 10, &got) == S_OK && got == 10 && memcmp(out, "0123456789", 10) == 0, "Read 10");

    LARGE_INTEGER mv;
    ULARGE_INTEGER pos;
    mv.QuadPart = 5;
    CHECK(stm->lpVtbl->Seek(stm, mv, 1 /* CUR */, &pos) == S_OK && pos.QuadPart == 15, "Seek CUR +5");
    CHECK(stm->lpVtbl->Read(stm, out, 5, &got) == S_OK && got == 5 && memcmp(out, "FGHIJ", 5) == 0, "Read after seek");

    mv.QuadPart = -4;
    CHECK(stm->lpVtbl->Seek(stm, mv, 2 /* END */, &pos) == S_OK && pos.QuadPart == payload_len - 4, "Seek END -4");
    CHECK(stm->lpVtbl->Read(stm, out, 20, &got) == S_OK && got == 4 && memcmp(out, "WXYZ", 4) == 0, "Read short at EOF");
    CHECK(stm->lpVtbl->Read(stm, out, 10, &got) == S_OK && got == 0, "Read at EOF");

    /* Invalid seeks */
    mv.QuadPart = -1;
    CHECK(stm->lpVtbl->Seek(stm, mv, 0 /* SET */, &pos) == E_INVALIDARG, "Seek negative SET");
    mv.QuadPart = (LONGLONG)payload_len + 1;
    CHECK(stm->lpVtbl->Seek(stm, mv, 0 /* SET */, &pos) == E_INVALIDARG, "Seek past END");
    mv.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
    CHECK(stm->lpVtbl->Seek(stm, mv, 1 /* CUR */, &pos) == E_INVALIDARG, "Seek overflow CUR");
    mv.QuadPart = 0;
    CHECK(stm->lpVtbl->Seek(stm, mv, 99, &pos) == E_INVALIDARG, "Seek bad origin");

    /* Stat */
    STATSTG_T stg;
    CHECK(stm->lpVtbl->Stat(stm, &stg, 1 /* STATFLAG_NONAME */) == S_OK && stg.type == 2 && stg.cbSize == payload_len, "Stat");
    CHECK(stm->lpVtbl->Stat(stm, &stg, 0x100) == (HRESULT)0x800300FF, "Stat invalid flag");

    /* CopyTo custom guest IStream */
    mv.QuadPart = 0;
    CHECK(stm->lpVtbl->Seek(stm, mv, 0, &pos) == S_OK, "Seek 0");
    SinkStream sink;
    memset(&sink, 0, sizeof(sink));
    sink.lpVtbl = &g_sink_vtbl;
    ULARGE_INTEGER req, cb_r, cb_w;
    req.QuadPart = 100;
    CHECK(stm->lpVtbl->CopyTo(stm, (IStreamT *)&sink, req, &cb_r, &cb_w) == S_OK, "CopyTo");
    CHECK(cb_r.QuadPart == payload_len && cb_w.QuadPart == payload_len && sink.pos == payload_len &&
          memcmp(sink.buf, payload, payload_len) == 0, "CopyTo content");

    /* Read-only / unimplemented methods return E_NOTIMPL */
    ULONG wr_out = 99;
    CHECK(stm->lpVtbl->Write(stm, "abc", 3, &wr_out) == E_NOTIMPL && wr_out == 0, "Write E_NOTIMPL");
    ULARGE_INTEGER u0 = { .QuadPart = 10 };
    CHECK(stm->lpVtbl->SetSize(stm, u0) == E_NOTIMPL, "SetSize E_NOTIMPL");
    CHECK(stm->lpVtbl->Commit(stm, 0) == E_NOTIMPL, "Commit E_NOTIMPL");
    CHECK(stm->lpVtbl->Revert(stm) == E_NOTIMPL, "Revert E_NOTIMPL");
    CHECK(stm->lpVtbl->LockRegion(stm, u0, u0, 1) == E_NOTIMPL, "LockRegion E_NOTIMPL");
    CHECK(stm->lpVtbl->UnlockRegion(stm, u0, u0, 1) == E_NOTIMPL, "UnlockRegion E_NOTIMPL");
    IStreamT *cloned = (IStreamT *)0x1234;
    CHECK(stm->lpVtbl->Clone(stm, &cloned) == E_NOTIMPL && cloned == NULL, "Clone E_NOTIMPL");

    /* Release down to 0 triggers custom FinalRelease once */
    g_custom_final_release_hits = 0;
    CHECK(stm->lpVtbl->Release(stm) == 2 && g_custom_final_release_hits == 0, "Release -> 2");
    CHECK(stm->lpVtbl->Release(stm) == 1 && g_custom_final_release_hits == 0, "Release -> 1");
    CHECK(stm->lpVtbl->Release(stm) == 0 && g_custom_final_release_hits == 1, "Release -> 0 triggers FinalRelease");

    /* Out-of-process MemoryStream (reading current process via duplicated handle) */
    HANDLE dup_proc = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup_proc,
                          PROCESS_VM_READ, FALSE, 0) && dup_proc != NULL, "DuplicateHandle VM_READ");
    RTL_MEMORY_STREAM_T oop;
    pInitOop(&oop);
    CHECK(oop.Vtbl != NULL && oop.FinalRelease == pFinalOop, "RtlInitOutOfProcessMemoryStream");
    oop.Begin = (BYTE *)payload;
    oop.Current = (BYTE *)payload;
    oop.End = (BYTE *)payload + payload_len;
    oop.ProcessHandle = dup_proc;

    IStreamT *ostm = (IStreamT *)&oop;
    CHECK(ostm->lpVtbl->AddRef(ostm) == 1, "OOP AddRef");
    memset(out, 0, sizeof(out));
    got = 0;
    CHECK(ostm->lpVtbl->Read(ostm, out, 12, &got) == S_OK && got == 12 && memcmp(out, "0123456789AB", 12) == 0,
          "RtlReadOutOfProcessMemoryStream");

    memset(&sink, 0, sizeof(sink));
    sink.lpVtbl = &g_sink_vtbl;
    req.QuadPart = 100;
    CHECK(ostm->lpVtbl->CopyTo(ostm, (IStreamT *)&sink, req, &cb_r, &cb_w) == S_OK, "RtlCopyOutOfProcessMemoryStreamTo");
    CHECK(cb_r.QuadPart == payload_len - 12 && cb_w.QuadPart == payload_len - 12 &&
          memcmp(sink.buf, payload + 12, payload_len - 12) == 0, "OOP CopyTo content");

    CHECK(ostm->lpVtbl->Release(ostm) == 0 && oop.ProcessHandle == NULL, "OOP FinalRelease closed ProcessHandle");

    /* R1 Major #6: Partial OOP CopyTo across readable page + NOACCESS page accounts & writes partial bytes */
    {
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2 pages for partial OOP CopyTo");
        if (two) {
            DWORD oldp = 0;
            memcpy(two + 4096 - 32, "PARTIAL_OOP_COPY_TEST_BYTES_1234", 32);
            CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect 2nd page NOACCESS");
            HANDLE hproc = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &hproc,
                                  PROCESS_VM_READ, FALSE, 0) && hproc != NULL, "Dup VM_READ for partial OOP");
            RTL_MEMORY_STREAM_T poop;
            pInitOop(&poop);
            poop.Begin = two + 4096 - 32;
            poop.Current = poop.Begin;
            poop.End = two + 4096 + 32;
            poop.ProcessHandle = hproc;
            IStreamT *pstm = (IStreamT *)&poop;
            pstm->lpVtbl->AddRef(pstm);

            memset(&sink, 0, sizeof(sink));
            sink.lpVtbl = &g_sink_vtbl;
            req.QuadPart = 64;
            cb_r.QuadPart = 0;
            cb_w.QuadPart = 0;
            HRESULT phr = pstm->lpVtbl->CopyTo(pstm, (IStreamT *)&sink, req, &cb_r, &cb_w);
            CHECK(phr < 0, "Partial OOP CopyTo returns failure hr=0x%lx", (unsigned long)phr);
            CHECK(cb_r.QuadPart == 32 && cb_w.QuadPart == 32 && sink.pos == 32 &&
                  memcmp(sink.buf, "PARTIAL_OOP_COPY_TEST_BYTES_1234", 32) == 0,
                  "Partial OOP CopyTo wrote 32 readable bytes (r=%llu w=%llu pos=%lu)",
                  (unsigned long long)cb_r.QuadPart, (unsigned long long)cb_w.QuadPart, (unsigned long)sink.pos);
            CHECK(poop.Current == poop.Begin + 32, "Partial OOP Current matches BytesRead");
            pstm->lpVtbl->Release(pstm);
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
}

static void test_propset(HMODULE ntdll)
{
    CHECK(sizeof(PV_T) == (sizeof(void *) == 8 ? 24 : 16), "PROPVARIANT size");
    CHECK(sizeof(STATPROPSETSTG_T) == 0x40, "STATPROPSETSTG size");

    typedef ULONG (WINAPI *guid2name_t)(const GUID *, WCHAR *);
    typedef NTSTATUS (WINAPI *name2guid_t)(ULONG, const WCHAR *, GUID *);
    typedef ULONG (WINAPI *proplen_t)(const SPV_T *, ULONG, USHORT, BYTE);
    typedef BOOLEAN (WINAPI *p2v_t)(const SPV_T *, USHORT, PV_T *, void *);
    typedef SPV_T *(WINAPI *v2p_t)(const PV_T *, USHORT, SPV_T *, ULONG *, ULONG, BOOLEAN, ULONG *);
    typedef NTSTATUS (WINAPI *create_ps_t)(void *, USHORT, const GUID *, const GUID *, void *, ULONG, ULONG, ULONG, void **);
    typedef NTSTATUS (WINAPI *close_ps_t)(void *);
    typedef NTSTATUS (WINAPI *flush_ps_t)(void *);
    typedef NTSTATUS (WINAPI *query_ps_t)(void *, STATPROPSETSTG_T *);
    typedef NTSTATUS (WINAPI *set_clsid_t)(void *, const GUID *);
    typedef NTSTATUS (WINAPI *set_props_t)(void *, ULONG, const PROPSPEC_T *, ULONG, ULONG *, const PV_T *);
    typedef NTSTATUS (WINAPI *query_props_t)(void *, ULONG, const PROPSPEC_T *, ULONG *, PV_T *, ULONG *);
    typedef NTSTATUS (WINAPI *enum_props_t)(void *, ULONG, ULONG *, ULONG *, STATPROPSTG_T *);
    typedef NTSTATUS (WINAPI *set_names_t)(void *, ULONG, const ULONG *, const WCHAR *const *);
    typedef NTSTATUS (WINAPI *query_names_t)(void *, ULONG, const ULONG *, WCHAR **);

    guid2name_t pG2N = (guid2name_t)GetProcAddress(ntdll, "RtlGuidToPropertySetName");
    name2guid_t pN2G = (name2guid_t)GetProcAddress(ntdll, "RtlPropertySetNameToGuid");
    proplen_t pPropLen = (proplen_t)GetProcAddress(ntdll, "PropertyLengthAsVariant");
    p2v_t pP2V = (p2v_t)GetProcAddress(ntdll, "RtlConvertPropertyToVariant");
    v2p_t pV2P = (v2p_t)GetProcAddress(ntdll, "RtlConvertVariantToProperty");
    create_ps_t pCreatePS = (create_ps_t)GetProcAddress(ntdll, "RtlCreatePropertySet");
    close_ps_t pClosePS = (close_ps_t)GetProcAddress(ntdll, "RtlClosePropertySet");
    flush_ps_t pFlushPS = (flush_ps_t)GetProcAddress(ntdll, "RtlFlushPropertySet");
    query_ps_t pQueryPS = (query_ps_t)GetProcAddress(ntdll, "RtlQueryPropertySet");
    set_clsid_t pSetCls1 = (set_clsid_t)GetProcAddress(ntdll, "RtlSetPropertySetClassId");
    set_clsid_t pSetCls2 = (set_clsid_t)GetProcAddress(ntdll, "RtlSetPropertyClassId");
    set_props_t pSetProps = (set_props_t)GetProcAddress(ntdll, "RtlSetProperties");
    query_props_t pQueryProps = (query_props_t)GetProcAddress(ntdll, "RtlQueryProperties");
    enum_props_t pEnumProps = (enum_props_t)GetProcAddress(ntdll, "RtlEnumerateProperties");
    set_names_t pSetNames = (set_names_t)GetProcAddress(ntdll, "RtlSetPropertyNames");
    query_names_t pQueryNames = (query_names_t)GetProcAddress(ntdll, "RtlQueryPropertyNames");

    /* GUID <-> PropertySetName */
    static const GUID fmt_sum = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } };
    static const GUID fmt_custom = { 0x12345678, 0x9ABC, 0xDEF0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    WCHAR namebuf[32] = { 0 };
    GUID out_g;

    ULONG nlen = pG2N(&fmt_sum, namebuf);
    CHECK(nlen == 19 && namebuf[0] == 5 && wcscmp(namebuf + 1, L"SummaryInformation") == 0, "SummaryInfo name len=%lu", (unsigned long)nlen);
    CHECK(pN2G(nlen, namebuf, &out_g) == STATUS_SUCCESS && memcmp(&out_g, &fmt_sum, sizeof(GUID)) == 0, "SummaryInfo roundtrip");

    nlen = pG2N(&fmt_custom, namebuf);
    CHECK(nlen == 27 && namebuf[0] == 5, "Custom GUID name len=%lu", (unsigned long)nlen);
    memset(&out_g, 0, sizeof(out_g));
    CHECK(pN2G(nlen, namebuf, &out_g) == STATUS_SUCCESS && memcmp(&out_g, &fmt_custom, sizeof(GUID)) == 0, "Custom GUID roundtrip");
    CHECK(pN2G(5, L"badnm", &out_g) == STATUS_INVALID_PARAMETER, "Invalid prop name rejected");
    CHECK(pG2N(NULL, namebuf) == 0, "RtlGuidToPropertySetName NULL");

    /* Variant <-> Serialized Property + PropertyLengthAsVariant + custom allocator */
    BYTE ser[256];
    ULONG cb = 0;
    PV_T vin;
    memset(&vin, 0, sizeof(vin));
    vin.vt = 31 /* VT_LPWSTR */;
    vin.pwszVal = (WCHAR *)L"PropTest534";

    /* Size query */
    CHECK(pV2P(&vin, 1200, NULL, &cb, 2, FALSE, NULL) == NULL && cb > 8, "V2P size query cb=%lu", (unsigned long)cb);
    ULONG alloc_cb = sizeof(ser);
    SPV_T *endp = pV2P(&vin, 1200, (SPV_T *)ser, &alloc_cb, 2, FALSE, NULL);
    CHECK(endp == (SPV_T *)(ser + cb) && alloc_cb == cb, "V2P serialize");

    ULONG vlen = pPropLen((const SPV_T *)ser, alloc_cb, 1200, 0);
    CHECK(vlen == sizeof(PV_T) + 12 * sizeof(WCHAR), "PropertyLengthAsVariant=%lu", (unsigned long)vlen);
    CHECK(pPropLen((const SPV_T *)ser, 2, 1200, 0) == 0, "PropertyLengthAsVariant truncated");

    GuestAlloc ga = { &g_guest_alloc_vtbl, 0 };
    PV_T vout;
    memset(&vout, 0, sizeof(vout));
    CHECK(pP2V((const SPV_T *)ser, 1200, &vout, &ga) == TRUE && vout.vt == 31 &&
          vout.pwszVal != NULL && wcscmp(vout.pwszVal, L"PropTest534") == 0 && ga.alloc_calls == 1,
          "P2V roundtrip calls=%d", ga.alloc_calls);
    free(vout.pwszVal);
    CHECK(pP2V((const SPV_T *)(uintptr_t)0x1234, 1200, &vout, NULL) == FALSE, "P2V bad ptr");

    /* R1 Major #3: Unprobed VT_BSTR and NULL PMemoryAllocator::Allocate slot must fail safely */
    {
        PV_T bad_bstr;
        memset(&bad_bstr, 0, sizeof(bad_bstr));
        bad_bstr.vt = 8 /* VT_BSTR */;
        bad_bstr.pwszVal = (WCHAR *)(uintptr_t)0x100;
        ULONG bcb = sizeof(ser);
        CHECK(pV2P(&bad_bstr, 1200, (SPV_T *)ser, &bcb, 2, FALSE, NULL) == NULL, "V2P unmapped VT_BSTR rejected safely");

        GuestAllocVtbl null_alloc_vtbl = { NULL, guest_free };
        GuestAlloc bad_ga = { &null_alloc_vtbl, 0 };
        CHECK(pP2V((const SPV_T *)ser, 1200, &vout, &bad_ga) == FALSE, "P2V NULL Allocate vtable slot rejected safely");
    }

    /* NTPROP handle API: create, set/query properties & names, enumerate, clsid, flush, close */
    static const GUID clsid1 = { 0xAAAAAAAA, 0xBBBB, 0xCCCC, { 1,2,3,4,5,6,7,8 } };
    static const GUID clsid2 = { 0xDDDDDDDD, 0xEEEE, 0xFFFF, { 8,7,6,5,4,3,2,1 } };
    void *np = NULL;
    CHECK(pCreatePS(NULL, 0, &fmt_custom, &clsid1, NULL, 0, 1200, 0x0409, &np) == STATUS_SUCCESS && np != NULL, "RtlCreatePropertySet");

    STATPROPSETSTG_T pss;
    CHECK(pQueryPS(np, &pss) == STATUS_SUCCESS && memcmp(&pss.fmtid, &fmt_custom, sizeof(GUID)) == 0 &&
          memcmp(&pss.clsid, &clsid1, sizeof(GUID)) == 0, "RtlQueryPropertySet");
    CHECK(pSetCls1(np, &clsid2) == STATUS_SUCCESS && pQueryPS(np, &pss) == STATUS_SUCCESS &&
          memcmp(&pss.clsid, &clsid2, sizeof(GUID)) == 0, "RtlSetPropertySetClassId");
    CHECK(pSetCls2(np, &clsid1) == STATUS_SUCCESS && pQueryPS(np, &pss) == STATUS_SUCCESS &&
          memcmp(&pss.clsid, &clsid1, sizeof(GUID)) == 0, "RtlSetPropertyClassId");
    CHECK(pFlushPS(np) == STATUS_SUCCESS, "RtlFlushPropertySet");

    PROPSPEC_T specs[2];
    PV_T vals[2];
    ULONG pids[2] = { 0, 0 };
    memset(specs, 0, sizeof(specs));
    memset(vals, 0, sizeof(vals));
    specs[0].ulKind = 1 /* PRSPEC_PROPID */; specs[0].propid = 10;
    vals[0].vt = 19 /* VT_UI4 */; vals[0].ulVal = 0x53400001u;
    specs[1].ulKind = 0 /* PRSPEC_LPWSTR */; specs[1].lpwstr = (WCHAR *)L"AuthorName";
    vals[1].vt = 31 /* VT_LPWSTR */; vals[1].pwszVal = (WCHAR *)L"WaveSix";

    CHECK(pSetProps(np, 2, specs, 20, pids, vals) == STATUS_SUCCESS && pids[0] == 10 && pids[1] == 20,
          "RtlSetProperties pids=%lu,%lu", (unsigned long)pids[0], (unsigned long)pids[1]);

    PV_T qvals[2];
    ULONG qpids[2] = { 0, 0 };
    ULONG found = 0;
    CHECK(pQueryProps(np, 2, specs, qpids, qvals, &found) == STATUS_SUCCESS && found == 2, "RtlQueryProperties found=%lu", (unsigned long)found);
    CHECK(qvals[0].vt == 19 && qvals[0].ulVal == 0x53400001u, "Query prop 0");
    CHECK(qvals[1].vt == 31 && qvals[1].pwszVal != NULL && wcscmp(qvals[1].pwszVal, L"WaveSix") == 0, "Query prop 1");
    HeapFree(GetProcessHeap(), 0, qvals[1].pwszVal);

    /* Property names */
    ULONG name_pid = 10;
    const WCHAR *nm_in = L"PropTen";
    WCHAR *nm_out = NULL;
    CHECK(pSetNames(np, 1, &name_pid, &nm_in) == STATUS_SUCCESS, "RtlSetPropertyNames");
    CHECK(pQueryNames(np, 1, &name_pid, &nm_out) == STATUS_SUCCESS && nm_out != NULL && wcscmp(nm_out, L"PropTen") == 0, "RtlQueryPropertyNames");
    HeapFree(GetProcessHeap(), 0, nm_out);

    /* Enumerate properties */
    ULONG ekey = 0, ecnt = 4;
    STATPROPSTG_T estats[4];
    memset(estats, 0, sizeof(estats));
    CHECK(pEnumProps(np, 0, &ekey, &ecnt, estats) == STATUS_SUCCESS && ecnt == 2 && ekey == 2,
          "RtlEnumerateProperties ecnt=%lu ekey=%lu", (unsigned long)ecnt, (unsigned long)ekey);
    for (ULONG i = 0; i < ecnt; i++) {
        if (estats[i].lpwstrName) HeapFree(GetProcessHeap(), 0, estats[i].lpwstrName);
    }

    /* Delete property 10 via VT_EMPTY */
    PV_T vempty;
    memset(&vempty, 0, sizeof(vempty));
    CHECK(pSetProps(np, 1, &specs[0], 2, NULL, &vempty) == STATUS_SUCCESS, "Delete prop via VT_EMPTY");
    found = 99;
    CHECK(pQueryProps(np, 1, &specs[0], NULL, &qvals[0], &found) == STATUS_SUCCESS && found == 0 && qvals[0].vt == 0,
          "Deleted prop returns VT_EMPTY");

    /* R1 Major #4: Named VT_EMPTY miss must not delete pid 0; failed clone must not leave orphaned name */
    {
        PROPSPEC_T p0s = { 1 /* PRSPEC_PROPID */, { 0 } };
        PV_T p0v;
        memset(&p0v, 0, sizeof(p0v));
        p0v.vt = 19; p0v.ulVal = 0xCAFE;
        CHECK(pSetProps(np, 1, &p0s, 2, NULL, &p0v) == STATUS_SUCCESS, "Set pid 0");

        PROPSPEC_T miss_s = { 0 /* PRSPEC_LPWSTR */, { 0 } };
        miss_s.lpwstr = (WCHAR *)L"DoesNotExist";
        CHECK(pSetProps(np, 1, &miss_s, 2, NULL, &vempty) == STATUS_SUCCESS, "Named VT_EMPTY miss");
        found = 0;
        CHECK(pQueryProps(np, 1, &p0s, NULL, &qvals[0], &found) == STATUS_SUCCESS && found == 1 && qvals[0].ulVal == 0xCAFE,
              "Named VT_EMPTY miss preserved pid 0");

        PROPSPEC_T orphan_s = { 0, { 0 } };
        orphan_s.lpwstr = (WCHAR *)L"ShouldNotOrphan";
        PV_T bad_bstr;
        memset(&bad_bstr, 0, sizeof(bad_bstr));
        bad_bstr.vt = 8 /* VT_BSTR */;
        bad_bstr.pwszVal = (WCHAR *)(uintptr_t)0x100;
        ULONG bad_pid = 0x9999;
        CHECK(pSetProps(np, 1, &orphan_s, 50, &bad_pid, &bad_bstr) != STATUS_SUCCESS, "SetProperties bad VT_BSTR fails");
        ULONG check_pid = 50;
        WCHAR *orphan_nm = (WCHAR *)0x1234;
        CHECK(pQueryNames(np, 1, &check_pid, &orphan_nm) == STATUS_SUCCESS && orphan_nm == NULL,
              "Failed SetProperties did not leave orphaned name");
    }

    CHECK(pClosePS(np) == STATUS_SUCCESS, "RtlClosePropertySet");
    CHECK(pClosePS(np) == STATUS_INVALID_HANDLE, "Double close rejected");
}

static void test_rxact(HMODULE ntdll)
{
    CHECK(sizeof(RTL_RXACT_LOG_T) == 12, "RTL_RXACT_LOG size");
    CHECK(sizeof(RTL_RXACT_CONTEXT_T) == (sizeof(void *) == 8 ? 0x30 : 0x18), "RTL_RXACT_CONTEXT size");

    typedef NTSTATUS (WINAPI *init_rx_t)(HANDLE, BOOLEAN, RTL_RXACT_CONTEXT_T **);
    typedef NTSTATUS (WINAPI *op_rx_t)(RTL_RXACT_CONTEXT_T *);
    typedef NTSTATUS (WINAPI *add_act_t)(RTL_RXACT_CONTEXT_T *, ULONG, const USTR *, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *add_attr_t)(RTL_RXACT_CONTEXT_T *, ULONG, const USTR *, HANDLE, const USTR *, ULONG, const void *, ULONG);

    init_rx_t pInitRX = (init_rx_t)GetProcAddress(ntdll, "RtlInitializeRXact");
    op_rx_t pStartRX = (op_rx_t)GetProcAddress(ntdll, "RtlStartRXact");
    add_act_t pAddAct = (add_act_t)GetProcAddress(ntdll, "RtlAddActionToRXact");
    add_attr_t pAddAttr = (add_attr_t)GetProcAddress(ntdll, "RtlAddAttributeActionToRXact");
    op_rx_t pApplyRX = (op_rx_t)GetProcAddress(ntdll, "RtlApplyRXact");
    op_rx_t pApplyNF = (op_rx_t)GetProcAddress(ntdll, "RtlApplyRXactNoFlush");
    op_rx_t pAbortRX = (op_rx_t)GetProcAddress(ntdll, "RtlAbortRXact");

    const WCHAR *root_path = L"Software\\Wave6RXactTest_534";
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Wave6RXactTest_534\\SubA");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Wave6RXactTest_534\\SubAbort");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Wave6RXactTest_534\\RXACT");
    RegDeleteKeyW(HKEY_CURRENT_USER, root_path);

    HKEY hroot = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hroot, NULL);
    CHECK(rc == ERROR_SUCCESS && hroot != NULL, "RegCreateKeyExW root rc=%ld", rc);

    RTL_RXACT_CONTEXT_T *ctx = NULL;
    CHECK(pInitRX(NULL, FALSE, &ctx) == STATUS_INVALID_HANDLE, "RtlInitializeRXact NULL handle");
    CHECK(pInitRX(hroot, FALSE, NULL) == STATUS_INVALID_PARAMETER, "RtlInitializeRXact NULL out");

    NTSTATUS st = pInitRX(hroot, FALSE, &ctx);
    CHECK((st == STATUS_RXACT_STATE_CREATED || st == STATUS_SUCCESS) && ctx != NULL && ctx->RootRegistryKey == hroot,
          "RtlInitializeRXact st=0x%lx", (unsigned long)st);

    /* State checks when not started */
    CHECK(pAbortRX(ctx) == STATUS_RXACT_INVALID_STATE, "Abort before start");
    CHECK(pApplyRX(ctx) == STATUS_RXACT_INVALID_STATE, "Apply before start");

    /* Abort test: queued writes must NOT appear in live registry */
    CHECK(pStartRX(ctx) == STATUS_SUCCESS && ctx->RXactLog != NULL, "RtlStartRXact #1");
    CHECK(pStartRX(ctx) == STATUS_RXACT_INVALID_STATE, "Double start rejected");

    WCHAR sub_abort_w[] = L"SubAbort";
    USTR sub_abort = { (USHORT)(8 * 2), (USHORT)(9 * 2), sub_abort_w };
    DWORD dw_val = 0x11223344u;
    CHECK(pAddAct(ctx, 2 /* SetValue */, &sub_abort, REG_DWORD, &dw_val, sizeof(dw_val)) == STATUS_SUCCESS, "AddAction abort");
    CHECK(ctx->RXactLog->OperationCount == 1, "OperationCount == 1");
    CHECK(pAbortRX(ctx) == STATUS_SUCCESS && ctx->RXactLog == NULL, "RtlAbortRXact");

    HKEY hchk = NULL;
    CHECK(RegOpenKeyExW(hroot, L"SubAbort", 0, KEY_READ, &hchk) != ERROR_SUCCESS, "Aborted subkey must not exist");

    /* Commit test with RtlApplyRXact */
    CHECK(pStartRX(ctx) == STATUS_SUCCESS, "RtlStartRXact #2");
    WCHAR sub_a_w[] = L"SubA";
    WCHAR val_num_w[] = L"NumVal";
    USTR sub_a = { (USHORT)(4 * 2), (USHORT)(5 * 2), sub_a_w };
    USTR val_num = { (USHORT)(6 * 2), (USHORT)(7 * 2), val_num_w };
    WCHAR def_str[] = L"DefaultVal";
    DWORD commit_dw = 0x534CAFE0u;

    CHECK(pAddAct(ctx, 2 /* SetValue */, &sub_a, REG_SZ, def_str, sizeof(def_str)) == STATUS_SUCCESS, "AddAction SubA default");
    /* R1 Major #5: INVALID_HANDLE_VALUE (-1) normalized to NULL so subkey path is opened/created */
    CHECK(pAddAttr(ctx, 4 /* SetAttr */, &sub_a, INVALID_HANDLE_VALUE, &val_num, REG_DWORD, &commit_dw, sizeof(commit_dw)) == STATUS_SUCCESS,
          "AddAttr SubA NumVal with INVALID_HANDLE_VALUE");
    CHECK(ctx->RXactLog->OperationCount == 2, "OperationCount == 2");
    /* R1 Minor #8: Tampering with guest-writable ctx->RXactLog must not crash Apply/Abort */
    ctx->RXactLog = (RTL_RXACT_LOG_T *)(uintptr_t)0x1234;
    CHECK(pApplyRX(ctx) == STATUS_SUCCESS && ctx->RXactLog == NULL, "RtlApplyRXact safe with tampered RXactLog");

    CHECK(RegOpenKeyExW(hroot, L"SubA", 0, KEY_READ, &hchk) == ERROR_SUCCESS && hchk != NULL, "Committed SubA exists");
    DWORD got_dw = 0, got_sz = sizeof(got_dw), got_ty = 0;
    CHECK(RegQueryValueExW(hchk, L"NumVal", NULL, &got_ty, (BYTE *)&got_dw, &got_sz) == ERROR_SUCCESS &&
          got_ty == REG_DWORD && got_dw == 0x534CAFE0u, "Committed NumVal=0x%lx", (unsigned long)got_dw);
    WCHAR got_str[32] = { 0 };
    got_sz = sizeof(got_str);
    CHECK(RegQueryValueExW(hchk, L"", NULL, &got_ty, (BYTE *)got_str, &got_sz) == ERROR_SUCCESS &&
          got_ty == REG_SZ && wcscmp(got_str, L"DefaultVal") == 0, "Committed default value");
    RegCloseKey(hchk);

    /* Commit delete with RtlApplyRXactNoFlush */
    CHECK(pStartRX(ctx) == STATUS_SUCCESS, "RtlStartRXact #3");
    CHECK(pAddAttr(ctx, 3 /* DeleteAttr */, &sub_a, NULL, &val_num, 0, NULL, 0) == STATUS_SUCCESS, "AddAttr Delete NumVal");
    CHECK(pAddAct(ctx, 1 /* Delete */, &sub_a, 0, NULL, 0) == STATUS_SUCCESS, "AddAction Delete SubA");
    CHECK(pApplyNF(ctx) == STATUS_SUCCESS, "RtlApplyRXactNoFlush");

    CHECK(RegOpenKeyExW(hroot, L"SubA", 0, KEY_READ, &hchk) != ERROR_SUCCESS, "Deleted SubA gone");

    /* Cleanup */
    if (ctx->RXactKey) CloseHandle(ctx->RXactKey);
    RegDeleteKeyW(hroot, L"RXACT");
    RegCloseKey(hroot);
    RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
}

static void test_plugplay(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *pnp_t)(ULONG, ULONG, void *, ULONG);
    pnp_t pNt = (pnp_t)GetProcAddress(ntdll, "NtGetPlugPlayEvent");
    pnp_t pZw = (pnp_t)GetProcAddress(ntdll, "ZwGetPlugPlayEvent");
    CHECK(pNt != NULL, "NtGetPlugPlayEvent resolved");
    CHECK(pZw == NULL, "ZwGetPlugPlayEvent absent (non-syscall Nt* must not pollute Zw* SSN table)");

    BYTE buf[0x60];
    CHECK(pNt(1, 0, buf, sizeof(buf)) == STATUS_INVALID_PARAMETER, "NtGetPlugPlayEvent res1!=0");
    CHECK(pNt(0, 2, buf, sizeof(buf)) == STATUS_INVALID_PARAMETER, "NtGetPlugPlayEvent res2!=0");
    CHECK(pNt(0, 0, NULL, sizeof(buf)) == STATUS_ACCESS_VIOLATION, "NtGetPlugPlayEvent NULL buf nonzero size");
    CHECK(pNt(0, 0, NULL, 0) == STATUS_INVALID_PARAMETER, "NtGetPlugPlayEvent NULL buf zero size");
    CHECK(pNt(0, 0, buf, 0x10) == STATUS_BUFFER_TOO_SMALL, "NtGetPlugPlayEvent small buf");
    CHECK(pNt(0, 0, (void *)(uintptr_t)0x100, sizeof(buf)) == STATUS_ACCESS_VIOLATION, "NtGetPlugPlayEvent bad ptr");
    CHECK(pNt(0, 0, buf, sizeof(buf)) == STATUS_NOT_IMPLEMENTED, "NtGetPlugPlayEvent valid");
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll)");
    if (!ntdll) return 1;

    test_all_exports_resolve(ntdll);
    test_csr(ntdll);
    test_memstream(ntdll);
    test_propset(ntdll);
    test_rxact(ntdll);
    test_plugplay(ntdll);

    if (g_fail) {
        fprintf(stderr, "NTDLL_WAVE6_534 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("NTDLL_WAVE6_534 OK\n");
    return 0;
}
