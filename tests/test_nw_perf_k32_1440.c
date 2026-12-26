/*
 * Regression test for Deadlock + New World hot-path leaf prologues
 * (kernel32.cpp, kernel32_heap.cpp, ntdll.cpp), H16E-6 (ftruncate EINTR),
 * and SIB-H16SP-14 (NtQueryDirectoryFile try_make_shared<dir_cursor>).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (err=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STRING_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS_ (WINAPI *pNtQueryPerformanceCounter)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef BOOL (WINAPI *pRtlQueryPerformanceCounter)(LARGE_INTEGER *);
typedef BOOL (WINAPI *pRtlQueryPerformanceFrequency)(LARGE_INTEGER *);
typedef void (WINAPI *pRestoreLastError)(DWORD);
typedef DWORD (WINAPI *ptimeGetTime)(void);
typedef void (WINAPI *pRtlInitUnicodeString)(UNICODE_STRING_ *, const WCHAR *);
typedef void (WINAPI *pRtlInitAnsiString)(ANSI_STRING_ *, const char *);
typedef void (WINAPI *pRtlCopyUnicodeString)(UNICODE_STRING_ *, const UNICODE_STRING_ *);
typedef PVOID (WINAPI *pEncodePointer)(PVOID);
typedef PVOID (WINAPI *pDecodePointer)(PVOID);
typedef BOOL (WINAPI *pIsNativeVhdBoot)(BOOL *);
typedef UINT (WINAPI *pGetSystemDEPPolicy)(void);
typedef BOOL (WINAPI *pGetConsoleSelectionInfo)(void *);
typedef DWORD (WINAPI *pRtlGetThreadErrorMode)(void);
typedef NTSTATUS_ (WINAPI *pRtlSetThreadErrorMode)(DWORD, DWORD *);
typedef BOOLEAN (WINAPI *pRtlAreLongPathsEnabled)(void);
typedef NTSTATUS_ (WINAPI *pRtlDisownModuleHeapAllocation)(HANDLE, PVOID);
typedef HANDLE (WINAPI *pCsrGetProcessId)(void);
typedef BOOL (WINAPI *pRtlSetUserValueHeap)(HANDLE, DWORD, PVOID, PVOID);
typedef BOOL (WINAPI *pRtlGetUserValueHeap)(HANDLE, DWORD, PVOID, PVOID *);
typedef NTSTATUS_ (WINAPI *pNtSetInformationFile)(HANDLE, IO_STATUS_BLOCK_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtQueryDirectoryFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *,
                                                  PVOID, ULONG, ULONG, BOOLEAN, UNICODE_STRING_ *, BOOLEAN);

#ifdef __x86_64__
/* Verify Windows x64 ABI non-volatile XMM6..XMM15 preservation across a 4-arg ms_abi call. */
static __attribute__((noinline)) uintptr_t call_check_xmm4(
    void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, int *xmm_ok)
{
    uint64_t saved[20] __attribute__((aligned(16)));
    uint64_t pat[20]   __attribute__((aligned(16)));
    uint64_t out[20]   __attribute__((aligned(16)));
    for (int i = 0; i < 10; i++) {
        pat[2 * i]     = 0x1122334455667788ULL ^ ((uint64_t)(i + 6) * 0x0101010101010101ULL);
        pat[2 * i + 1] = 0x99AABBCCDDEEFF00ULL ^ ((uint64_t)(i + 6) * 0x1020304050607080ULL);
    }
    uintptr_t ret = 0;
    __asm__ volatile(
        "movdqa %%xmm6,   0(%[sv])\n\t"
        "movdqa %%xmm7,  16(%[sv])\n\t"
        "movdqa %%xmm8,  32(%[sv])\n\t"
        "movdqa %%xmm9,  48(%[sv])\n\t"
        "movdqa %%xmm10, 64(%[sv])\n\t"
        "movdqa %%xmm11, 80(%[sv])\n\t"
        "movdqa %%xmm12, 96(%[sv])\n\t"
        "movdqa %%xmm13,112(%[sv])\n\t"
        "movdqa %%xmm14,128(%[sv])\n\t"
        "movdqa %%xmm15,144(%[sv])\n\t"
        "movdqa   0(%[pt]), %%xmm6\n\t"
        "movdqa  16(%[pt]), %%xmm7\n\t"
        "movdqa  32(%[pt]), %%xmm8\n\t"
        "movdqa  48(%[pt]), %%xmm9\n\t"
        "movdqa  64(%[pt]), %%xmm10\n\t"
        "movdqa  80(%[pt]), %%xmm11\n\t"
        "movdqa  96(%[pt]), %%xmm12\n\t"
        "movdqa 112(%[pt]), %%xmm13\n\t"
        "movdqa 128(%[pt]), %%xmm14\n\t"
        "movdqa 144(%[pt]), %%xmm15\n\t"
        "mov %[fn], %%rax\n\t"
        "mov %[a1], %%rcx\n\t"
        "mov %[a2], %%rdx\n\t"
        "mov %[a3], %%r8\n\t"
        "mov %[a4], %%r9\n\t"
        "sub $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "add $32, %%rsp\n\t"
        "mov %%rax, %[ret]\n\t"
        "movdqa %%xmm6,   0(%[ou])\n\t"
        "movdqa %%xmm7,  16(%[ou])\n\t"
        "movdqa %%xmm8,  32(%[ou])\n\t"
        "movdqa %%xmm9,  48(%[ou])\n\t"
        "movdqa %%xmm10, 64(%[ou])\n\t"
        "movdqa %%xmm11, 80(%[ou])\n\t"
        "movdqa %%xmm12, 96(%[ou])\n\t"
        "movdqa %%xmm13,112(%[ou])\n\t"
        "movdqa %%xmm14,128(%[ou])\n\t"
        "movdqa %%xmm15,144(%[ou])\n\t"
        "movdqa   0(%[sv]), %%xmm6\n\t"
        "movdqa  16(%[sv]), %%xmm7\n\t"
        "movdqa  32(%[sv]), %%xmm8\n\t"
        "movdqa  48(%[sv]), %%xmm9\n\t"
        "movdqa  64(%[sv]), %%xmm10\n\t"
        "movdqa  80(%[sv]), %%xmm11\n\t"
        "movdqa  96(%[sv]), %%xmm12\n\t"
        "movdqa 112(%[sv]), %%xmm13\n\t"
        "movdqa 128(%[sv]), %%xmm14\n\t"
        "movdqa 144(%[sv]), %%xmm15\n\t"
        : [ret] "=&m"(ret)
        : [sv] "r"(saved), [pt] "r"(pat), [ou] "r"(out),
          [fn] "m"(fn), [a1] "m"(a1), [a2] "m"(a2), [a3] "m"(a3), [a4] "m"(a4)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    *xmm_ok = (memcmp(pat, out, sizeof pat) == 0);
    return ret;
}
#endif

typedef struct {
    HANDLE target;
    volatile LONG stop;
    volatile LONG bursts;
} SuspCtx;

static DWORD WINAPI susp_storm_thread(LPVOID arg)
{
    SuspCtx *ctx = (SuspCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (SuspendThread(ctx->target) != (DWORD)-1) {
            ResumeThread(ctx->target);
            InterlockedIncrement(&ctx->bursts);
        }
        Sleep(0);
    }
    return 0;
}

typedef struct {
    HANDLE heap;
    void *ptr;
    HANDLE ready_ev;
    volatile LONG done;
    void *res;
} HeapLockCtx;

static DWORD WINAPI heap_lock_worker(LPVOID arg)
{
    HeapLockCtx *ctx = (HeapLockCtx *)arg;
    SetEvent(ctx->ready_ev);
    ctx->res = HeapReAlloc(ctx->heap, 0, ctx->ptr, 48);
    InterlockedExchange(&ctx->done, 1);
    return 0;
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE mm  = LoadLibraryA("winmm.dll");
    CHECK(k32 != NULL && nt != NULL, "module handles");

    pNtQueryPerformanceCounter NtQPC = (pNtQueryPerformanceCounter)GetProcAddress(nt, "NtQueryPerformanceCounter");
    pRtlQueryPerformanceCounter RtlQPC = (pRtlQueryPerformanceCounter)GetProcAddress(nt, "RtlQueryPerformanceCounter");
    pRtlQueryPerformanceFrequency RtlQPF = (pRtlQueryPerformanceFrequency)GetProcAddress(nt, "RtlQueryPerformanceFrequency");
    pRestoreLastError RestoreLastErr = (pRestoreLastError)GetProcAddress(k32, "RestoreLastError");
    pRestoreLastError RtlRestoreLastErr = (pRestoreLastError)GetProcAddress(nt, "RtlRestoreLastWin32Error");
    ptimeGetTime fn_tgt = mm ? (ptimeGetTime)GetProcAddress(mm, "timeGetTime") : NULL;
    pRtlInitUnicodeString RtlInitUS = (pRtlInitUnicodeString)GetProcAddress(nt, "RtlInitUnicodeString");
    pRtlInitAnsiString RtlInitAS = (pRtlInitAnsiString)GetProcAddress(nt, "RtlInitAnsiString");
    pRtlCopyUnicodeString RtlCopyUS = (pRtlCopyUnicodeString)GetProcAddress(nt, "RtlCopyUnicodeString");
    pEncodePointer fnEnc = (pEncodePointer)GetProcAddress(k32, "EncodePointer");
    pDecodePointer fnDec = (pDecodePointer)GetProcAddress(k32, "DecodePointer");
    pEncodePointer fnRtlEnc = (pEncodePointer)GetProcAddress(nt, "RtlEncodePointer");
    pDecodePointer fnRtlDec = (pDecodePointer)GetProcAddress(nt, "RtlDecodePointer");
    pIsNativeVhdBoot fnVhd = (pIsNativeVhdBoot)GetProcAddress(k32, "IsNativeVhdBoot");
    pGetSystemDEPPolicy fnDep = (pGetSystemDEPPolicy)GetProcAddress(k32, "GetSystemDEPPolicy");
    pGetConsoleSelectionInfo fnCsi = (pGetConsoleSelectionInfo)GetProcAddress(k32, "GetConsoleSelectionInfo");
    pRtlGetThreadErrorMode fnGetTem = (pRtlGetThreadErrorMode)GetProcAddress(nt, "RtlGetThreadErrorMode");
    pRtlSetThreadErrorMode fnSetTem = (pRtlSetThreadErrorMode)GetProcAddress(nt, "RtlSetThreadErrorMode");
    pRtlAreLongPathsEnabled fnLongPaths = (pRtlAreLongPathsEnabled)GetProcAddress(nt, "RtlAreLongPathsEnabled");
    pRtlDisownModuleHeapAllocation fnDisown = (pRtlDisownModuleHeapAllocation)GetProcAddress(nt, "RtlDisownModuleHeapAllocation");
    pCsrGetProcessId fnCsr = (pCsrGetProcessId)GetProcAddress(nt, "CsrGetProcessId");
    pRtlSetUserValueHeap fnSetUV = (pRtlSetUserValueHeap)GetProcAddress(nt, "RtlSetUserValueHeap");
    pRtlGetUserValueHeap fnGetUV = (pRtlGetUserValueHeap)GetProcAddress(nt, "RtlGetUserValueHeap");
    pNtSetInformationFile NtSetInfoFile = (pNtSetInformationFile)GetProcAddress(nt, "NtSetInformationFile");
    pNtQueryDirectoryFile NtQueryDirFile = (pNtQueryDirectoryFile)GetProcAddress(nt, "NtQueryDirectoryFile");

    /* 1. QPC / QPF / NtQPC / GetTickCount / GetTickCount64 / timeGetTime + XMM6..15 parity */
    LARGE_INTEGER freq = { 0 }, c0 = { 0 }, c1 = { 0 };
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart == 10000000LL, "QueryPerformanceFrequency == 10MHz");
    if (RtlQPF) {
        LARGE_INTEGER rf = { 0 };
        CHECK(RtlQPF(&rf) && rf.QuadPart == 10000000LL, "RtlQueryPerformanceFrequency == 10MHz");
    }
    CHECK(QueryPerformanceCounter(&c0), "QPC initial");
    LONGLONG prev_q = c0.QuadPart;
    int mono_q_ok = 1;
    for (int i = 0; i < 50000; i++) {
        LARGE_INTEGER cur;
        if (!QueryPerformanceCounter(&cur) || cur.QuadPart < prev_q) { mono_q_ok = 0; break; }
        prev_q = cur.QuadPart;
    }
    CHECK(mono_q_ok, "QPC 50k monotonic");
    Sleep(2);
    CHECK(QueryPerformanceCounter(&c1) && c1.QuadPart > c0.QuadPart, "QPC advances");
    if (RtlQPC) {
        LARGE_INTEGER rc = { 0 };
        CHECK(RtlQPC(&rc) && rc.QuadPart >= c1.QuadPart, "RtlQPC monotonic");
    }
    if (NtQPC) {
        LARGE_INTEGER nc = { 0 }, nf = { 0 };
        CHECK(NtQPC(&nc, &nf) == 0 && nf.QuadPart == 10000000LL && nc.QuadPart >= c1.QuadPart, "NtQPC(&c,&f)");
        CHECK(NtQPC(&nc, NULL) == 0, "NtQPC(&c,NULL)");
        nf.QuadPart = 0x12345678LL;
        CHECK((ULONG)NtQPC(NULL, &nf) == 0xC0000005u && nf.QuadPart == 0x12345678LL, "NtQPC(NULL,&f) AV no write");
    }

    ULONGLONG t64_0 = GetTickCount64();
    DWORD t32_0 = GetTickCount();
    CHECK((DWORD)(t32_0 - (DWORD)t64_0) <= 50u, "GetTickCount coherent with GetTickCount64");
    ULONGLONG prev_t = t64_0;
    int mono_t_ok = 1;
    for (int i = 0; i < 20000; i++) {
        ULONGLONG cur = GetTickCount64();
        if (cur < prev_t) { mono_t_ok = 0; break; }
        prev_t = cur;
    }
    CHECK(mono_t_ok, "GetTickCount64 20k monotonic");
    if (fn_tgt) {
        DWORD m0 = fn_tgt();
        DWORD t32_1 = GetTickCount();
        CHECK((DWORD)(t32_1 - m0) <= 50u || (DWORD)(m0 - t32_1) <= 50u, "timeGetTime coherent with GetTickCount");
    }

#ifdef __x86_64__
    {
        int ok = 0;
        LARGE_INTEGER xq = { 0 }, xf = { 0 };
        uintptr_t r = call_check_xmm4((void *)GetProcAddress(k32, "QueryPerformanceCounter"), (uintptr_t)&xq, 0, 0, 0, &ok);
        CHECK(r == 1 && ok && xq.QuadPart >= c1.QuadPart, "QPC preserves XMM6..15");
        r = call_check_xmm4((void *)GetProcAddress(k32, "QueryPerformanceFrequency"), (uintptr_t)&xf, 0, 0, 0, &ok);
        CHECK(r == 1 && ok && xf.QuadPart == 10000000LL, "QPF preserves XMM6..15");
        r = call_check_xmm4((void *)GetProcAddress(k32, "GetTickCount"), 0, 0, 0, 0, &ok);
        CHECK(ok && r != 0, "GetTickCount preserves XMM6..15");
        r = call_check_xmm4((void *)GetProcAddress(k32, "GetTickCount64"), 0, 0, 0, 0, &ok);
        CHECK(ok && r >= prev_t, "GetTickCount64 preserves XMM6..15");
        if (NtQPC) {
            r = call_check_xmm4((void *)NtQPC, (uintptr_t)&xq, (uintptr_t)&xf, 0, 0, &ok);
            CHECK(r == 0 && ok && xf.QuadPart == 10000000LL, "NtQPC preserves XMM6..15");
        }
        call_check_xmm4((void *)GetProcAddress(k32, "SetLastError"), 0x13572468u, 0, 0, 0, &ok);
        CHECK(ok, "SetLastError preserves XMM6..15");
        r = call_check_xmm4((void *)GetProcAddress(k32, "GetLastError"), 0, 0, 0, 0, &ok);
        CHECK(ok && (DWORD)r == 0x13572468u, "GetLastError preserves XMM6..15");
    }
#endif

    /* 2. LastError / CompareFileTime / lstrlenW / RtlInitUnicodeString / EncodePointer / DEP / VHD / ConsoleSelection */
    SetLastError(0);
    CHECK(GetLastError() == 0, "LastError 0");
    SetLastError(0xDEADBEEFu);
    CHECK(GetLastError() == 0xDEADBEEFu, "LastError 0xDEADBEEF");
    if (RestoreLastErr) {
        RestoreLastErr(0x42424242u);
        CHECK(GetLastError() == 0x42424242u, "RestoreLastError");
    }
    if (RtlRestoreLastErr) {
        RtlRestoreLastErr(0x11223344u);
        CHECK(GetLastError() == 0x11223344u, "RtlRestoreLastWin32Error");
    }
    FILETIME fa = { 10, 1 }, fb = { 20, 1 };
    CHECK(CompareFileTime(&fa, &fb) == -1 && CompareFileTime(&fb, &fa) == 1 && CompareFileTime(&fa, &fa) == 0, "CompareFileTime");
    CHECK(lstrlenW(NULL) == 0 && lstrlenW(L"") == 0 && lstrlenW(L"hello_world_1234567890_abcdef") == 29, "lstrlenW");
    if (RtlInitUS) {
        UNICODE_STRING_ us;
        RtlInitUS(&us, L"abc");
        CHECK(us.Length == 6 && us.MaximumLength == 8 && us.Buffer != NULL, "RtlInitUnicodeString normal");
        RtlInitUS(&us, NULL);
        CHECK(us.Length == 0 && us.MaximumLength == 0 && us.Buffer == NULL, "RtlInitUnicodeString NULL");
    }
    if (fnEnc && fnDec) {
        void *sample = (void *)&freq;
        void *e = fnEnc(sample);
        CHECK(e != sample && fnDec(e) == sample, "EncodePointer/DecodePointer");
        if (fnRtlEnc && fnRtlDec)
            CHECK(fnRtlEnc(sample) == e && fnRtlDec(e) == sample, "RtlEncodePointer/RtlDecodePointer");
    }
    if (fnVhd) {
        BOOL vhd = TRUE;
        CHECK(!fnVhd(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "IsNativeVhdBoot(NULL)");
        CHECK(fnVhd(&vhd) && vhd == FALSE, "IsNativeVhdBoot(&vhd)");
    }
    if (fnDep) CHECK(fnDep() == 1, "GetSystemDEPPolicy == 1");
    if (fnCsi) {
        BYTE buf[16];
        memset(buf, 0xCC, sizeof buf);
        CHECK(!fnCsi(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetConsoleSelectionInfo(NULL)");
        CHECK(fnCsi(buf) && buf[0] == 0 && buf[15] == 0, "GetConsoleSelectionInfo valid");
    }

    /* 3. HeapReAlloc fast path, HEAP_ZERO_MEMORY, HEAP_REALLOC_IN_PLACE_ONLY, HEAP_NO_SERIALIZE + HeapLock, UserValue, vblk MEM_FREE */
    HANDLE ph = GetProcessHeap();
    unsigned char *p = (unsigned char *)HeapAlloc(ph, 0, 40);
    CHECK(p != NULL, "HeapAlloc 40");
    if (p) {
        memset(p, 0xA5, 40);
        unsigned char *p2;
#ifdef __x86_64__
        int ok = 0;
        p2 = (unsigned char *)call_check_xmm4((void *)GetProcAddress(k32, "HeapReAlloc"), (uintptr_t)ph, 0, (uintptr_t)p, 48, &ok);
        CHECK(ok, "HeapReAlloc fast path preserves XMM6..15");
#else
        p2 = (unsigned char *)HeapReAlloc(ph, 0, p, 48);
#endif
        CHECK(p2 == p && HeapSize(ph, 0, p2) == 48, "HeapReAlloc in-place 40->48");
        int keep_ok = 1;
        for (int i = 0; i < 40; i++) if (p2[i] != 0xA5) keep_ok = 0;
        CHECK(keep_ok, "HeapReAlloc preserved 40 bytes");

        /* Shrink to 32, dirty trailing slot bytes, grow back to 48 with HEAP_ZERO_MEMORY */
        p2 = (unsigned char *)HeapReAlloc(ph, 0, p2, 32);
        CHECK(p2 == p && HeapSize(ph, 0, p2) == 32, "HeapReAlloc shrink 48->32");
        memset(p2 + 32, 0xCC, 16);
        p2 = (unsigned char *)HeapReAlloc(ph, HEAP_ZERO_MEMORY, p2, 48);
        CHECK(p2 == p && HeapSize(ph, 0, p2) == 48, "HeapReAlloc HEAP_ZERO_MEMORY 32->48");
        int z_ok = 1;
        for (int i = 0; i < 32; i++) if (p2[i] != 0xA5) z_ok = 0;
        for (int i = 32; i < 48; i++) if (p2[i] != 0x00) z_ok = 0;
        CHECK(z_ok, "HeapReAlloc HEAP_ZERO_MEMORY zeroed [32..48)");

        /* HEAP_REALLOC_IN_PLACE_ONLY: shrink + zero-grow within cap, fail above cap */
        p2 = (unsigned char *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, p2, 16);
        CHECK(p2 == p && HeapSize(ph, 0, p2) == 16, "IN_PLACE_ONLY shrink 48->16");
        memset(p2 + 16, 0xDD, 32);
        p2 = (unsigned char *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, p2, 48);
        CHECK(p2 == p && HeapSize(ph, 0, p2) == 48, "IN_PLACE_ONLY|ZERO grow 16->48");
        int iz_ok = 1;
        for (int i = 0; i < 16; i++) if (p2[i] != 0xA5) iz_ok = 0;
        for (int i = 16; i < 48; i++) if (p2[i] != 0x00) iz_ok = 0;
        CHECK(iz_ok, "IN_PLACE_ONLY|ZERO zeroed [16..48)");
        void *fail_ip = HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, p2, 4096);
        CHECK(fail_ip == NULL && HeapSize(ph, 0, p2) == 48 && p2[0] == 0xA5, "IN_PLACE_ONLY > cap returns NULL");

        /* User value preservation across in-place realloc (exercises g_heap_user_info_count slow path) */
        if (fnSetUV && fnGetUV) {
            void *uv_in = (void *)(uintptr_t)0xCAFEBABEu;
            void *uv_out = NULL;
            CHECK(fnSetUV(ph, 0, p2, uv_in), "RtlSetUserValueHeap");
            p2 = (unsigned char *)HeapReAlloc(ph, 0, p2, 40);
            CHECK(p2 != NULL && fnGetUV(ph, 0, p2, &uv_out) && uv_out == uv_in, "RtlGetUserValueHeap survives HeapReAlloc");
        }
        CHECK(HeapFree(ph, 0, p2), "HeapFree LFH block");
    }

    /* Private heap: HEAP_NO_SERIALIZE + HeapLock serialization parity */
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "HeapCreate private");
    if (priv) {
        void *q = HeapAlloc(priv, 0, 32);
        CHECK(q != NULL, "HeapAlloc private 32");
        if (q) {
            void *q2 = HeapReAlloc(priv, HEAP_NO_SERIALIZE, q, 40);
            CHECK(q2 != NULL && HeapSize(priv, 0, q2) == 40, "HeapReAlloc HEAP_NO_SERIALIZE unlocked");
            CHECK(HeapLock(priv), "HeapLock private");
            HeapLockCtx hctx = { priv, q2, CreateEventA(NULL, TRUE, FALSE, NULL), 0, NULL };
            HANDLE th = CreateThread(NULL, 0, heap_lock_worker, &hctx, 0, NULL);
            WaitForSingleObject(hctx.ready_ev, 5000);
            Sleep(5);
            CHECK(InterlockedCompareExchange(&hctx.done, 0, 0) == 0, "worker blocked while HeapLock held");
            void *q3 = HeapReAlloc(priv, HEAP_NO_SERIALIZE, q2, 44);
            CHECK(q3 == q2 && HeapSize(priv, 0, q3) == 44, "owner HeapReAlloc HEAP_NO_SERIALIZE under HeapLock");
            CHECK(HeapUnlock(priv), "HeapUnlock private");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CloseHandle(hctx.ready_ev);
            CHECK(InterlockedCompareExchange(&hctx.done, 0, 0) == 1 && hctx.res != NULL && HeapSize(priv, 0, hctx.res) == 48,
                  "worker HeapReAlloc succeeded after HeapUnlock");
            HeapFree(priv, 0, hctx.res);
        }
        /* Large vblk allocation: HeapFree MUST release VA to MEM_FREE (Win11 parity, kernelext.c:2436) */
        void *big = HeapAlloc(priv, 0, 3u << 20);
        CHECK(big != NULL, "HeapAlloc 3MiB vblk");
        if (big) {
            void *big2 = HeapReAlloc(priv, 0, big, (3u << 20) + 4096u);
            CHECK(big2 != NULL, "HeapReAlloc 3MiB vblk");
            CHECK(HeapFree(priv, 0, big2 ? big2 : big), "HeapFree 3MiB vblk");
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(big2 ? big2 : big, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "vblk HeapFree -> MEM_FREE");
        }
        CHECK(HeapDestroy(priv), "HeapDestroy private");
    }

    /* 4. ntdll: H16E-6 (NtSetInformationFile FileEndOfFileInformation under SIG_SUSPEND storm) + SIB-H16SP-14 (NtQueryDirectoryFile) + leaf exports */
    char tmp_dir[MAX_PATH], sub_dir[MAX_PATH], fpath[MAX_PATH];
    DWORD tlen = GetTempPathA(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathA");
    snprintf(sub_dir, sizeof sub_dir, "%snw_perf_k32_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(sub_dir, NULL), "CreateDirectoryA temp");
    snprintf(fpath, sizeof fpath, "%s\\eof_test.bin", sub_dir);
    HANDLE fh = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileA eof_test");
    if (fh != INVALID_HANDLE_VALUE && NtSetInfoFile) {
        HANDLE cur_th = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th, 0, FALSE, DUPLICATE_SAME_ACCESS);
        SuspCtx sctx = { cur_th, 0, 0 };
        HANDLE sth = cur_th ? CreateThread(NULL, 0, susp_storm_thread, &sctx, 0, NULL) : NULL;
        int eof_ok = 1;
        for (int i = 0; i < 400; i++) {
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            LARGE_INTEGER sz;
            sz.QuadPart = (i & 1) ? 8192LL : 1024LL + i;
            NTSTATUS_ st = NtSetInfoFile(fh, &iosb, &sz, sizeof sz, 20 /* FileEndOfFileInformation */);
            if (st != 0) { eof_ok = 0; break; }
        }
        if (sth) {
            InterlockedExchange(&sctx.stop, 1);
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
        }
        if (cur_th) CloseHandle(cur_th);
        CHECK(eof_ok, "NtSetInformationFile(FileEndOfFileInformation) 400x under suspend storm");
        LARGE_INTEGER fsz = { 0 };
        CHECK(GetFileSizeEx(fh, &fsz) && fsz.QuadPart == 8192LL, "final file size == 8192");
        CloseHandle(fh);
    }

    /* SIB-H16SP-14: NtQueryDirectoryFile cursor allocation + restart + mask */
    char f2[MAX_PATH];
    snprintf(f2, sizeof f2, "%s\\second.txt", sub_dir);
    HANDLE fh2 = CreateFileA(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh2 != INVALID_HANDLE_VALUE) CloseHandle(fh2);
    HANDLE dh = CreateFileA(sub_dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(dh != INVALID_HANDLE_VALUE, "open dir handle");
    if (dh != INVALID_HANDLE_VALUE && NtQueryDirFile) {
        BYTE dbuf[1024];
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        int count = 0;
        NTSTATUS_ st = NtQueryDirFile(dh, NULL, NULL, NULL, &iosb, dbuf, sizeof dbuf, 3 /* FileBothDirectoryInformation */, TRUE, NULL, TRUE);
        while (st == 0) {
            count++;
            st = NtQueryDirFile(dh, NULL, NULL, NULL, &iosb, dbuf, sizeof dbuf, 3, TRUE, NULL, FALSE);
        }
        CHECK(count >= 4 && (ULONG)st == 0x80000006u /* STATUS_NO_MORE_FILES */, "NtQueryDirectoryFile full scan");
        /* Restart with wildcard mask */
        UNICODE_STRING_ mask;
        WCHAR wmask[] = L"*.txt";
        mask.Buffer = wmask; mask.Length = 10; mask.MaximumLength = 12;
        st = NtQueryDirFile(dh, NULL, NULL, NULL, &iosb, dbuf, sizeof dbuf, 3, TRUE, &mask, TRUE);
        CHECK(st == 0, "NtQueryDirectoryFile restart *.txt found");
        st = NtQueryDirFile(dh, NULL, NULL, NULL, &iosb, dbuf, sizeof dbuf, 3, TRUE, NULL, FALSE);
        CHECK((ULONG)st == 0x80000006u, "NtQueryDirectoryFile *.txt end");
        CloseHandle(dh);
    }
    DeleteFileA(fpath);
    DeleteFileA(f2);
    RemoveDirectoryA(sub_dir);

    /* ntdll pure leaf exports */
    if (fnGetTem && fnSetTem) {
        DWORD old_m = 0, cur_m = fnGetTem();
        CHECK((ULONG)fnSetTem(0x1u, &old_m) == 0xC00000EFu, "RtlSetThreadErrorMode invalid");
        CHECK(fnSetTem(0x10u, &old_m) == 0 && old_m == cur_m && fnGetTem() == 0x10u, "RtlSetThreadErrorMode/Get");
        CHECK(fnSetTem(cur_m, NULL) == 0 && fnGetTem() == cur_m, "RtlSetThreadErrorMode restore");
    }
    if (fnLongPaths) CHECK(fnLongPaths() == TRUE, "RtlAreLongPathsEnabled == TRUE");
    if (fnDisown) {
        CHECK((ULONG)fnDisown(NULL, (void *)1) == 0xC000000Du, "RtlDisownModuleHeapAllocation(NULL)");
        CHECK(fnDisown(ph, (void *)1) == 0, "RtlDisownModuleHeapAllocation valid");
    }
    if (fnCsr) CHECK(fnCsr() != NULL, "CsrGetProcessId != 0");
    if (RtlInitAS) {
        ANSI_STRING_ as;
        RtlInitAS(&as, "titania");
        CHECK(as.Length == 7 && as.MaximumLength == 8 && strcmp(as.Buffer, "titania") == 0, "RtlInitAnsiString");
    }
    if (RtlCopyUS && RtlInitUS) {
        WCHAR dst_buf[16];
        UNICODE_STRING_ src, dst = { 0, sizeof dst_buf, dst_buf };
        RtlInitUS(&src, L"perf");
        RtlCopyUS(&dst, &src);
        CHECK(dst.Length == 8 && wcscmp(dst_buf, L"perf") == 0, "RtlCopyUnicodeString");
    }

    if (mm) FreeLibrary(mm);
    if (g_fail) {
        fprintf(stderr, "TEST_NW_PERF_K32_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    puts("TEST_NW_PERF_K32_1440 OK");
    return 0;
}
