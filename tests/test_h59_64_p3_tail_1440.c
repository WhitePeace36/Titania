#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- NT types ---- */
typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
} FILE_BASIC_INFORMATION_;

typedef NTSTATUS (NTAPI *PFN_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *PFN_NtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR, BOOLEAN *);
typedef NTSTATUS (NTAPI *PFN_NtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);
typedef NTSTATUS (NTAPI *PFN_NtQueryAttributesFile)(OBJECT_ATTRIBUTES_ *, FILE_BASIC_INFORMATION_ *);

typedef struct {
    ULONG i[2];
    ULONG buf[4];
    unsigned char in[64];
    unsigned char digest[16];
} MD5_CTX_;
typedef VOID (NTAPI *PFN_MD5Init)(MD5_CTX_ *);
typedef VOID (NTAPI *PFN_MD5Update)(MD5_CTX_ *, const unsigned char *, unsigned int);
typedef VOID (NTAPI *PFN_MD5Final)(MD5_CTX_ *);

/* ---- VEH helper for MD5Init fault test ---- */
static volatile int g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;
static void *g_veh_fault_page = NULL;

static LONG CALLBACK md5_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_veh_fault_page &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t pg = (uintptr_t)g_veh_fault_page;
        if (fa >= pg && fa < pg + 4096) {
            DWORD oldp = 0;
            g_veh_hits++;
            g_veh_code = ep->ExceptionRecord->ExceptionCode;
            VirtualProtect(g_veh_fault_page, 4096, PAGE_READWRITE, &oldp);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#ifdef __x86_64__
static void fill_xmm6_15(uint64_t out[20])
{
    for (int i = 0; i < 10; i++) {
        out[i * 2]     = 0x1122334455667700ull | (uint64_t)(i + 6);
        out[i * 2 + 1] = 0x8899AABBCCDDEE00ull | (uint64_t)(i + 6);
    }
}
static int check_xmm6_15_preserved(PFN_NtCancelWaitCompletionPacket fn, HANDLE h, BOOLEAN rem, NTSTATUS *out_st)
{
    uint64_t expect[20], after[20];
    fill_xmm6_15(expect);
    memset(after, 0, sizeof(after));
    NTSTATUS st = 0;
    __asm__ __volatile__(
        "movdqu   0(%[ex]), %%xmm6\n\t"
        "movdqu  16(%[ex]), %%xmm7\n\t"
        "movdqu  32(%[ex]), %%xmm8\n\t"
        "movdqu  48(%[ex]), %%xmm9\n\t"
        "movdqu  64(%[ex]), %%xmm10\n\t"
        "movdqu  80(%[ex]), %%xmm11\n\t"
        "movdqu  96(%[ex]), %%xmm12\n\t"
        "movdqu 112(%[ex]), %%xmm13\n\t"
        "movdqu 128(%[ex]), %%xmm14\n\t"
        "movdqu 144(%[ex]), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "mov %[h], %%rcx\n\t"
        "movzbl %[rem], %%edx\n\t"
        "call *%[fn]\n\t"
        "add $40, %%rsp\n\t"
        "mov %%eax, %[st]\n\t"
        "movdqu %%xmm6,    0(%[af])\n\t"
        "movdqu %%xmm7,   16(%[af])\n\t"
        "movdqu %%xmm8,   32(%[af])\n\t"
        "movdqu %%xmm9,   48(%[af])\n\t"
        "movdqu %%xmm10,  64(%[af])\n\t"
        "movdqu %%xmm11,  80(%[af])\n\t"
        "movdqu %%xmm12,  96(%[af])\n\t"
        "movdqu %%xmm13, 112(%[af])\n\t"
        "movdqu %%xmm14, 128(%[af])\n\t"
        "movdqu %%xmm15, 144(%[af])\n\t"
        : [st] "=&r"(st)
        : [ex] "r"(expect), [af] "r"(after), [fn] "r"(fn), [h] "r"(h), [rem] "r"(rem)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc"
    );
    *out_st = st;
    return memcmp(expect, after, sizeof(expect)) == 0;
}
#endif

/* ---- 1. WCP NtAssociateWaitCompletionPacket / NtCancelWaitCompletionPacket ---- */
static void test_wcp(HMODULE ntdll)
{
    PFN_NtCreateWaitCompletionPacket pCreate =
        (PFN_NtCreateWaitCompletionPacket)GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    PFN_NtAssociateWaitCompletionPacket pAssoc =
        (PFN_NtAssociateWaitCompletionPacket)GetProcAddress(ntdll, "NtAssociateWaitCompletionPacket");
    PFN_NtCancelWaitCompletionPacket pCancel =
        (PFN_NtCancelWaitCompletionPacket)GetProcAddress(ntdll, "NtCancelWaitCompletionPacket");
    CHECK(pCreate && pAssoc && pCancel, "WCP exports missing");
    if (!pCreate || !pAssoc || !pCancel) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wcp = NULL;
    CHECK(iocp && ev, "CreateIoCompletionPort/CreateEventW failed");
    NTSTATUS st = pCreate(&wcp, 0x001F0001u, NULL);
    CHECK(st == 0 && wcp != NULL, "NtCreateWaitCompletionPacket st=0x%lx", (unsigned long)st);

    /* Error paths (must preserve ABI & exact NTSTATUS) */
    BOOLEAN sig = 0xAA;
    st = pAssoc(wcp, iocp, ev, NULL, NULL, 0, 0, (BOOLEAN *)(uintptr_t)0x1000);
    CHECK(st == (NTSTATUS)0xC0000005, "bad already_signaled st=0x%lx", (unsigned long)st);
    st = pAssoc((HANDLE)(uintptr_t)0x123456, iocp, ev, NULL, NULL, 0, 0, &sig);
    CHECK(st == (NTSTATUS)0xC0000008, "invalid wcp handle st=0x%lx", (unsigned long)st);
    st = pAssoc(ev, iocp, ev, NULL, NULL, 0, 0, &sig);
    CHECK(st == (NTSTATUS)0xC0000024, "wrong wcp type st=0x%lx", (unsigned long)st);
    st = pAssoc((HANDLE)(LONG_PTR)-1, iocp, ev, NULL, NULL, 0, 0, &sig);
    CHECK(st == (NTSTATUS)0xC0000024, "pseudo wcp handle st=0x%lx", (unsigned long)st);
    st = pAssoc(wcp, ev, ev, NULL, NULL, 0, 0, &sig);
    CHECK(st == (NTSTATUS)0xC0000024, "wrong iocp type st=0x%lx", (unsigned long)st);
    st = pAssoc(wcp, iocp, (HANDLE)(LONG_PTR)-4, NULL, NULL, 0, 0, &sig);
    CHECK(st == (NTSTATUS)0xC0000024, "pseudo token target st=0x%lx", (unsigned long)st);

    /* Unsignaled event -> SetEvent -> dequeue */
    sig = 0x77;
    st = pAssoc(wcp, iocp, ev, (PVOID)(uintptr_t)0xCAFE, (PVOID)(uintptr_t)0xBEEF, 0, 42, &sig);
    CHECK(st == 0 && sig == 0, "assoc unsignaled st=0x%lx sig=%u", (unsigned long)st, (unsigned)sig);
    CHECK(SetEvent(ev), "SetEvent failed");
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 2000), "GQCS failed");
    CHECK(bytes == 42 && key == 0xCAFE && (uintptr_t)ov == 0xBEEF,
          "GQCS mismatch bytes=%lu key=0x%Ix ov=%p", (unsigned long)bytes, key, (void *)ov);

    /* Already-signaled event -> cancel with remove_signaled=TRUE */
    sig = 0;
    st = pAssoc(wcp, iocp, ev, (PVOID)(uintptr_t)0x1111, (PVOID)(uintptr_t)0x2222, 0, 7, &sig);
    CHECK(st == 0 && sig == 1, "assoc signaled st=0x%lx sig=%u", (unsigned long)st, (unsigned)sig);
#ifdef __x86_64__
    CHECK(check_xmm6_15_preserved(pCancel, wcp, TRUE, &st), "XMM6-15 clobbered in NtCancelWCP");
#else
    st = pCancel(wcp, TRUE);
#endif
    CHECK(st == 0, "cancel signaled st=0x%lx", (unsigned long)st);
    CHECK(!GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 20) && GetLastError() == WAIT_TIMEOUT,
          "cancelled packet still queued");

    /* Pseudo current-process target (-1) -> cancel */
    sig = 1;
    st = pAssoc(wcp, iocp, (HANDLE)(LONG_PTR)-1, (PVOID)1, (PVOID)2, 0, 3, &sig);
    CHECK(st == 0 && sig == 0, "assoc -1 st=0x%lx sig=%u", (unsigned long)st, (unsigned)sig);
    st = pCancel(wcp, FALSE);
    CHECK(st == 0, "cancel -1 st=0x%lx", (unsigned long)st);

#ifdef __x86_64__
    /* Also verify XMM6-15 preserved on error path of NtCancelWaitCompletionPacket */
    CHECK(check_xmm6_15_preserved(pCancel, (HANDLE)(LONG_PTR)-1, FALSE, &st),
          "XMM6-15 clobbered on NtCancelWCP error path");
    CHECK(st == (NTSTATUS)0xC0000024, "cancel -1 handle st=0x%lx", (unsigned long)st);
#endif

    CloseHandle(wcp);
    CloseHandle(ev);
    CloseHandle(iocp);
}

/* ---- 2. MD5Init (TT_NOSP + SEH retry parity) ---- */
static void test_md5(HMODULE ntdll)
{
    PFN_MD5Init pInit = (PFN_MD5Init)GetProcAddress(ntdll, "MD5Init");
    PFN_MD5Update pUpd = (PFN_MD5Update)GetProcAddress(ntdll, "MD5Update");
    PFN_MD5Final pFin = (PFN_MD5Final)GetProcAddress(ntdll, "MD5Final");
    CHECK(pInit && pUpd && pFin, "MD5 exports missing");
    if (!pInit || !pUpd || !pFin) return;

    MD5_CTX_ ctx;
    memset(&ctx, 0xCC, sizeof(ctx));
    pInit(&ctx);
    pUpd(&ctx, (const unsigned char *)"abc", 3);
    pFin(&ctx);
    static const unsigned char expect_abc[16] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    CHECK(memcmp(ctx.digest, expect_abc, 16) == 0, "MD5('abc') digest mismatch");

    /* Fault + CONTINUE_EXECUTION retry on read-only page */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(pg != NULL, "VirtualAlloc RO failed");
    if (pg) {
        g_veh_hits = 0;
        g_veh_code = 0;
        g_veh_fault_page = pg;
        PVOID vh = AddVectoredExceptionHandler(1, md5_veh);
        pInit((MD5_CTX_ *)pg);
        RemoveVectoredExceptionHandler(vh);
        g_veh_fault_page = NULL;
        CHECK(g_veh_hits == 1 && g_veh_code == EXCEPTION_ACCESS_VIOLATION,
              "MD5Init RO fault hits=%d code=0x%lx", g_veh_hits, (unsigned long)g_veh_code);
        pUpd((MD5_CTX_ *)pg, (const unsigned char *)"abc", 3);
        pFin((MD5_CTX_ *)pg);
        CHECK(memcmp(((MD5_CTX_ *)pg)->digest, expect_abc, 16) == 0,
              "MD5Init resumed digest mismatch");
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* ---- 3. GLOBALROOT\ prefix peeling depth 8 -> 32 ---- */
static void test_globalroot_depth(HMODULE ntdll)
{
    PFN_NtQueryAttributesFile pQaf =
        (PFN_NtQueryAttributesFile)GetProcAddress(ntdll, "NtQueryAttributesFile");
    CHECK(pQaf != NULL, "NtQueryAttributesFile missing");
    if (!pQaf) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    CHECK(GetTempFileNameW(tmp_dir, L"gr3", 0, tmp_file) != 0, "GetTempFileNameW failed");

    /* Build \??\GLOBALROOT repeated K times + \??\<tmp_file> */
    static const int depths[] = { 10, 31, 32 };
    for (int di = 0; di < 3; di++) {
        int hops = depths[di];
        WCHAR buf[1024];
        size_t pos = 0;
        for (int i = 0; i < hops; i++) {
            const WCHAR pfx[] = L"\\??\\GLOBALROOT";
            size_t len = wcslen(pfx);
            memcpy(buf + pos, pfx, len * sizeof(WCHAR));
            pos += len;
        }
        const WCHAR tail_pfx[] = L"\\??\\";
        memcpy(buf + pos, tail_pfx, 4 * sizeof(WCHAR));
        pos += 4;
        size_t flen = wcslen(tmp_file);
        memcpy(buf + pos, tmp_file, (flen + 1) * sizeof(WCHAR));
        pos += flen;

        UNICODE_STRING_ us;
        us.Length = (USHORT)(pos * sizeof(WCHAR));
        us.MaximumLength = (USHORT)((pos + 1) * sizeof(WCHAR));
        us.Buffer = buf;
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
        FILE_BASIC_INFORMATION_ fbi;
        memset(&fbi, 0, sizeof(fbi));
        NTSTATUS st = pQaf(&oa, &fbi);
        if (hops <= 31) {
            CHECK(st == 0, "GLOBALROOT hops=%d expected STATUS_SUCCESS got 0x%lx", hops, (unsigned long)st);
        } else {
            CHECK(st == (NTSTATUS)0xC000003A,
                  "GLOBALROOT hops=%d expected STATUS_OBJECT_PATH_NOT_FOUND got 0x%lx",
                  hops, (unsigned long)st);
        }
    }
    DeleteFileW(tmp_file);
}

/* ---- 4. urlmon GetBindInfo local staging & fault safety ---- */
typedef struct {
    ULONG cbSize;
    LPWSTR szExtraInfo;
    struct { DWORD tymed; void *u; void *pUnk; } stgmedData;
    DWORD grfBindInfoF;
    DWORD dwBindVerb;
    LPWSTR szCustomVerb;
    DWORD cbstgmedData;
    DWORD dwOptions;
    DWORD dwOptionsFlags;
    DWORD dwCodePage;
    SECURITY_ATTRIBUTES securityAttributes;
    GUID iid;
    void *pUnk;
    DWORD dwReserved;
} BINDINFO_TEST;

typedef struct IInternetBindInfoVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetBindInfo)(void *, DWORD *, BINDINFO_TEST *);
    HRESULT (STDMETHODCALLTYPE *GetBindString)(void *, ULONG, LPWSTR *, ULONG, ULONG *);
} IInternetBindInfoVtbl_;
typedef struct { IInternetBindInfoVtbl_ *lpVtbl; } IInternetBindInfo_;

typedef struct IInternetProtocolVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *Start)(void *, LPCWSTR, void *, IInternetBindInfo_ *, DWORD, HANDLE_PTR);
    HRESULT (STDMETHODCALLTYPE *Continue)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *Abort)(void *, HRESULT, DWORD);
    HRESULT (STDMETHODCALLTYPE *Terminate)(void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Suspend)(void *);
    HRESULT (STDMETHODCALLTYPE *Resume)(void *);
    HRESULT (STDMETHODCALLTYPE *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (STDMETHODCALLTYPE *LockRequest)(void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *UnlockRequest)(void *);
} IInternetProtocolVtbl_;

typedef struct IClassFactoryVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (STDMETHODCALLTYPE *LockServer)(void *, BOOL);
} IClassFactoryVtbl_;

typedef struct IInternetSessionVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *RegisterNameSpace)(void *, void *, const GUID *, LPCWSTR, ULONG, LPCWSTR *, DWORD);
    HRESULT (STDMETHODCALLTYPE *UnregisterNameSpace)(void *, void *, LPCWSTR);
} IInternetSessionVtbl_;

static const GUID IID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID IID_IClassFactory_t = { 0x00000001, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID IID_IInternetProtocol_t = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID IID_IInternetProtocolRoot_t = { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID CLSID_CustomProto_t = { 0x59641440, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };

static int g_proto_started = 0;

static HRESULT STDMETHODCALLTYPE proto_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &IID_IUnknown_t, 16) == 0 ||
        memcmp(riid, &IID_IInternetProtocol_t, 16) == 0 ||
        memcmp(riid, &IID_IInternetProtocolRoot_t, 16) == 0) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE proto_addref(void *self) { (void)self; return 2; }
static ULONG STDMETHODCALLTYPE proto_release(void *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE proto_start(void *self, LPCWSTR url, void *sink, IInternetBindInfo_ *bi, DWORD grf, HANDLE_PTR res)
{
    (void)self; (void)url; (void)sink; (void)grf; (void)res;
    g_proto_started++;
    CHECK(bi != NULL, "pOIBindInfo NULL in Start");
    if (bi) {
        DWORD bindf = 0xDEADBEEFu;
        BINDINFO_TEST b;
        memset(&b, 0xAA, sizeof(b));
        b.cbSize = sizeof(b);
        HRESULT hr = bi->lpVtbl->GetBindInfo(bi, &bindf, &b);
        CHECK(hr == S_OK, "BindInfoTO::GetBindInfo valid hr=0x%lx", (unsigned long)hr);
        CHECK(b.cbSize == sizeof(b) && b.dwReserved == 0 && b.szExtraInfo == NULL,
              "BindInfoTO::GetBindInfo staging mismatch cb=%lu res=%lu",
              (unsigned long)b.cbSize, (unsigned long)b.dwReserved);
        CHECK((bindf & 0x00100000u) != 0, "BindInfoTO::GetBindInfo missing BINDF_FROMURLMON");

        /* Partial cbSize = sizeof(ULONG) */
        memset(&b, 0x55, sizeof(b));
        b.cbSize = sizeof(ULONG);
        hr = bi->lpVtbl->GetBindInfo(bi, &bindf, &b);
        CHECK(hr == S_OK && b.cbSize == sizeof(ULONG) && (uintptr_t)b.szExtraInfo == (uintptr_t)(sizeof(void*) == 8 ? 0x5555555555555555ull : 0x55555555u),
              "BindInfoTO::GetBindInfo small cbSize hr=0x%lx", (unsigned long)hr);

        /* Invalid cbSize and read-only buffers -> E_INVALIDARG without crashing */
        b.cbSize = 2;
        hr = bi->lpVtbl->GetBindInfo(bi, &bindf, &b);
        CHECK(hr == E_INVALIDARG, "BindInfoTO::GetBindInfo too-small cbSize hr=0x%lx", (unsigned long)hr);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro) {
            DWORD oldp = 0;
            ((BINDINFO_TEST *)ro)->cbSize = sizeof(BINDINFO_TEST);
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            hr = bi->lpVtbl->GetBindInfo(bi, &bindf, (BINDINFO_TEST *)ro);
            CHECK(hr == E_INVALIDARG, "BindInfoTO::GetBindInfo RO pbindinfo hr=0x%lx", (unsigned long)hr);
            b.cbSize = sizeof(b);
            hr = bi->lpVtbl->GetBindInfo(bi, (DWORD *)ro, &b);
            CHECK(hr == E_INVALIDARG, "BindInfoTO::GetBindInfo RO grfBINDF hr=0x%lx", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        hr = bi->lpVtbl->GetBindInfo(bi, &bindf, (BINDINFO_TEST *)(uintptr_t)0x1000);
        CHECK(hr == E_INVALIDARG, "BindInfoTO::GetBindInfo unmapped pbindinfo hr=0x%lx", (unsigned long)hr);
    }
    return E_ABORT;
}
static HRESULT STDMETHODCALLTYPE proto_continue(void *s, void *d) { (void)s; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE proto_abort(void *s, HRESULT hr, DWORD o) { (void)s; (void)hr; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE proto_term(void *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE proto_susp(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE proto_res(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE proto_read(void *s, void *p, ULONG c, ULONG *r) { (void)s; (void)p; (void)c; if (r) *r = 0; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE proto_seek(void *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)m; (void)o; (void)n; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE proto_lock(void *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE proto_unlock(void *s) { (void)s; return S_OK; }

static IInternetProtocolVtbl_ g_proto_vtbl = {
    proto_qi, proto_addref, proto_release,
    proto_start, proto_continue, proto_abort, proto_term,
    proto_susp, proto_res, proto_read, proto_seek, proto_lock, proto_unlock
};
static struct { IInternetProtocolVtbl_ *lpVtbl; } g_proto_obj = { &g_proto_vtbl };

static HRESULT STDMETHODCALLTYPE cf_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &IID_IUnknown_t, 16) == 0 || memcmp(riid, &IID_IClassFactory_t, 16) == 0) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE cf_create(void *self, void *outer, const GUID *riid, void **out)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    return proto_qi(&g_proto_obj, riid, out);
}
static HRESULT STDMETHODCALLTYPE cf_lock(void *self, BOOL lock) { (void)self; (void)lock; return S_OK; }
static IClassFactoryVtbl_ g_cf_vtbl = { cf_qi, proto_addref, proto_release, cf_create, cf_lock };
static struct { IClassFactoryVtbl_ *lpVtbl; } g_cf_obj = { &g_cf_vtbl };

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CoInternetGetSession)(DWORD, void **, DWORD);
typedef HRESULT (WINAPI *PFN_URLOpenBlockingStreamW)(void *, LPCWSTR, void **, DWORD, void *);

static void test_urlmon_getbindinfo(void)
{
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    HMODULE urlmon = LoadLibraryW(L"urlmon.dll");
    CHECK(ole32 && urlmon, "ole32/urlmon load failed");
    if (!ole32 || !urlmon) return;
    PFN_CoInitializeEx pCoInit = (PFN_CoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    PFN_CoUninitialize pCoUninit = (PFN_CoUninitialize)GetProcAddress(ole32, "CoUninitialize");
    PFN_CoInternetGetSession pGetSess = (PFN_CoInternetGetSession)GetProcAddress(urlmon, "CoInternetGetSession");
    PFN_URLOpenBlockingStreamW pOpen = (PFN_URLOpenBlockingStreamW)GetProcAddress(urlmon, "URLOpenBlockingStreamW");
    CHECK(pCoInit && pCoUninit && pGetSess && pOpen, "urlmon/ole32 exports missing");
    if (!pCoInit || !pCoUninit || !pGetSess || !pOpen) return;

    pCoInit(NULL, 0);
    struct { IInternetSessionVtbl_ *lpVtbl; } *sess = NULL;
    HRESULT hr = pGetSess(0, (void **)&sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%lx", (unsigned long)hr);
    if (sess) {
        hr = sess->lpVtbl->RegisterNameSpace(sess, &g_cf_obj, &CLSID_CustomProto_t, L"ttbind59", 0, NULL, 0);
        CHECK(hr == S_OK, "RegisterNameSpace hr=0x%lx", (unsigned long)hr);
        void *stm = NULL;
        g_proto_started = 0;
        /* lpfnCB == NULL exercises ProxyUrlBsc::GetBindInfo AND NsBindSink::BindInfoTO::GetBindInfo */
        (void)pOpen(NULL, L"ttbind59://host/path", &stm, 0, NULL);
        CHECK(g_proto_started == 1, "custom protocol Start not invoked (%d)", g_proto_started);
        if (stm) ((IInternetBindInfo_ *)stm)->lpVtbl->Release(stm);
        sess->lpVtbl->UnregisterNameSpace(sess, &g_cf_obj, L"ttbind59");
        sess->lpVtbl->Release(sess);
    }
    pCoUninit();
}

/* ---- 5. d3dkmt kmt_multi_waiter_drain_retired under TerminateThread ---- */
typedef UINT D3DKMT_HANDLE_;
typedef struct {
    DWORD LowPart;
    LONG HighPart;
} LUID_;
typedef struct {
    D3DKMT_HANDLE_ hAdapter;
    LUID_ AdapterLuid;
    ULONG NumOfSources;
    BOOL bPrecisePresentRegionsPreferred;
} D3DKMT_ADAPTERINFO_;
typedef struct {
    ULONG NumAdapters;
    D3DKMT_ADAPTERINFO_ Adapters[16];
} D3DKMT_ENUMADAPTERS_;
typedef struct {
    union {
        D3DKMT_HANDLE_ hAdapter;
        void *pAdapter;
    } u;
    UINT Flags;
    D3DKMT_HANDLE_ hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} D3DKMT_CREATEDEVICE_;
typedef struct {
    D3DKMT_HANDLE_ hDevice;
} D3DKMT_DESTROYDEVICE_;
typedef struct {
    D3DKMT_HANDLE_ hAdapter;
} D3DKMT_CLOSEADAPTER_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    } u;
    D3DKMT_HANDLE_ hSharedHandle;
} D3DDDI_SYNCHRONIZATIONOBJECTINFO2_;
typedef struct {
    D3DKMT_HANDLE_ hDevice;
    D3DDDI_SYNCHRONIZATIONOBJECTINFO2_ Info;
    D3DKMT_HANDLE_ hSyncObject;
} D3DKMT_CREATESYNCHRONIZATIONOBJECT2_;
typedef struct {
    D3DKMT_HANDLE_ hSyncObject;
} D3DKMT_DESTROYSYNCHRONIZATIONOBJECT_;
typedef struct {
    D3DKMT_HANDLE_ hDevice;
    UINT ObjectCount;
    const D3DKMT_HANDLE_ *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU_;

typedef NTSTATUS (APIENTRY *PFN_D3DKMTEnumAdapters)(D3DKMT_ENUMADAPTERS_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTCreateDevice)(D3DKMT_CREATEDEVICE_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTDestroyDevice)(D3DKMT_DESTROYDEVICE_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTCloseAdapter)(D3DKMT_CLOSEADAPTER_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTCreateSyncObj2)(D3DKMT_CREATESYNCHRONIZATIONOBJECT2_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTDestroySyncObj)(D3DKMT_DESTROYSYNCHRONIZATIONOBJECT_ *);
typedef NTSTATUS (APIENTRY *PFN_D3DKMTWaitFromCpu)(D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU_ *);

typedef struct {
    PFN_D3DKMTWaitFromCpu pWait;
    D3DKMT_HANDLE_ hDevice;
    D3DKMT_HANDLE_ syncs[2];
    HANDLE ready_ev;
} kmt_wait_ctx;

static DWORD WINAPI kmt_multi_wait_worker(LPVOID arg)
{
    kmt_wait_ctx *c = (kmt_wait_ctx *)arg;
    UINT64 vals[2] = { 10, 10 };
    D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU_ w;
    memset(&w, 0, sizeof(w));
    w.hDevice = c->hDevice;
    w.ObjectCount = 2;
    w.ObjectHandleArray = c->syncs;
    w.FenceValueArray = vals;
    SetEvent(c->ready_ev);
    c->pWait(&w);
    return 0;
}

static void test_d3dkmt_multi_waiter_retire(void)
{
    HMODULE gdi = LoadLibraryW(L"gdi32.dll");
    if (!gdi) return;
    PFN_D3DKMTEnumAdapters pEnum = (PFN_D3DKMTEnumAdapters)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    PFN_D3DKMTCreateDevice pCDev = (PFN_D3DKMTCreateDevice)GetProcAddress(gdi, "D3DKMTCreateDevice");
    PFN_D3DKMTDestroyDevice pDDev = (PFN_D3DKMTDestroyDevice)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    PFN_D3DKMTCloseAdapter pClose = (PFN_D3DKMTCloseAdapter)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    PFN_D3DKMTCreateSyncObj2 pCSync = (PFN_D3DKMTCreateSyncObj2)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    PFN_D3DKMTDestroySyncObj pDSync = (PFN_D3DKMTDestroySyncObj)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    PFN_D3DKMTWaitFromCpu pWait = (PFN_D3DKMTWaitFromCpu)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(pEnum && pCDev && pDDev && pClose && pCSync && pDSync && pWait, "D3DKMT exports missing");
    if (!pEnum || !pCDev || !pDDev || !pClose || !pCSync || !pDSync || !pWait) return;

    D3DKMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof(ea));
    NTSTATUS st = pEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters > 0 && ea.Adapters[0].hAdapter != 0,
          "D3DKMTEnumAdapters st=0x%lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != 0 || ea.NumAdapters == 0) return;

    D3DKMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof(cd));
    cd.u.hAdapter = ea.Adapters[0].hAdapter;
    st = pCDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=0x%lx", (unsigned long)st);
    if (st == 0) {
        D3DKMT_HANDLE_ syncs[2] = { 0, 0 };
        for (int i = 0; i < 2; i++) {
            D3DKMT_CREATESYNCHRONIZATIONOBJECT2_ cs;
            memset(&cs, 0, sizeof(cs));
            cs.hDevice = cd.hDevice;
            cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
            cs.Info.u.MonitoredFence.InitialFenceValue = 1;
            st = pCSync(&cs);
            CHECK(st == 0 && cs.hSyncObject != 0, "D3DKMTCreateSyncObj2[%d] st=0x%lx", i, (unsigned long)st);
            syncs[i] = cs.hSyncObject;
        }
        if (syncs[0] && syncs[1]) {
            /* Spawn & terminate multiple multi-waiter threads so kmt_multi_waiter_drop retires
             * nodes onto retired_multi_waiters, then drain via subsequent multi-wait. */
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            kmt_wait_ctx ctx = { pWait, cd.hDevice, { syncs[0], syncs[1] }, ev };
            for (int iter = 0; iter < 4; iter++) {
                ResetEvent(ev);
                HANDLE th = CreateThread(NULL, 0, kmt_multi_wait_worker, &ctx, 0, NULL);
                CHECK(th != NULL, "CreateThread failed");
                if (th) {
                    WaitForSingleObject(ev, 2000);
                    Sleep(10);
                    TerminateThread(th, 0);
                    WaitForSingleObject(th, 2000);
                    CloseHandle(th);
                }
            }
            CloseHandle(ev);
            /* Trigger drain with an already-satisfied multi-wait */
            UINT64 sat[2] = { 1, 1 };
            D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU_ w;
            memset(&w, 0, sizeof(w));
            w.hDevice = cd.hDevice;
            w.ObjectCount = 2;
            w.ObjectHandleArray = syncs;
            w.FenceValueArray = sat;
            st = pWait(&w);
            CHECK(st == 0, "post-terminate multi-wait drain st=0x%lx", (unsigned long)st);
        }
        for (int i = 0; i < 2; i++) {
            if (syncs[i]) {
                D3DKMT_DESTROYSYNCHRONIZATIONOBJECT_ ds = { syncs[i] };
                pDSync(&ds);
            }
        }
        D3DKMT_DESTROYDEVICE_ dd = { cd.hDevice };
        pDDev(&dd);
    }
    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        D3DKMT_CLOSEADAPTER_ ca = { ea.Adapters[i].hAdapter };
        pClose(&ca);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    if (ntdll) {
        test_wcp(ntdll);
        test_md5(ntdll);
        test_globalroot_depth(ntdll);
    }
    test_urlmon_getbindinfo();
    test_d3dkmt_multi_waiter_retire();
    if (g_fail) {
        fprintf(stderr, "TEST_H59_64_P3_TAIL_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H59_64_P3_TAIL_1440 OK\n");
    return 0;
}
