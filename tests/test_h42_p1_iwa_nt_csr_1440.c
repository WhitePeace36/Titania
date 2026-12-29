/* Hunt 42 P1 regression tests (w1440-h42-p1-iwa-nt-csr):
 *   1. H42-IWA-05 (instrcb.cpp): i386 QUEUE_USER_APC_CALLBACK_DATA_CONTEXT (0x10000) places
 *      APC_CALLBACK_DATA & ContextRecord on guest stack (< 2 GiB on non-LAA i386), never SYSSTACK.
 *   2. H42-IWA-06 (ntdll_prof_enclave.cpp, ntdll_ktm_syscalls.cpp): Win11 probe-before-handle
 *      and info-class/length-before-handle precedence on NtCreateProfile{,Ex} and all 8 KTM
 *      Nt{Query,Set}Information* syscalls.
 *   3. H42-IWA-07 (ntdll_prof_enclave.cpp, ntdll_csr.cpp): fault-safe peek/poke, RW->RO zero
 *      partial clobbers, IOSB padding preservation, WinSqm long strings & datapoint ops, CSR/ApiSet.
 *   4. H42-IWA-08 (ntdll_ktm_syscalls.cpp): post-lock/query fault-safe writes & zero RW->RO
 *      partial clobbers across KTM Nt{Query,Set}Information* and NtEnumerateTransactionObject.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;

#define ST_OK                  ((NTSTATUS_)0x00000000L)
#define ST_INVALID_INFO_CLASS  ((NTSTATUS_)0xC0000003L)
#define ST_INFO_LEN_MISMATCH   ((NTSTATUS_)0xC0000004L)
#define ST_ACCESS_VIOLATION    ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_PARAMETER   ((NTSTATUS_)0xC000000DL)
#define ST_BUFFER_TOO_SMALL    ((NTSTATUS_)0xC0000023L)
#define ST_NOT_SUPPORTED       ((NTSTATUS_)0xC00000BBL)
#define ST_INVALID_PARAM_7     ((NTSTATUS_)0xC00000F5L)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { ULONG_PTR Mask; USHORT Group; USHORT Reserved[3]; } GRP_AFF_;
typedef struct { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0; ULONG_PTR Reserved1; } APC_CB_DATA_;
typedef struct { ULONG Size; void *Prev; ULONG PointerCount; void *BufferEnd; ULONG_PTR Offsets[1]; } CSR_CAP_;
typedef struct {
    USHORT DataLength, TotalLength, Type, DataInfoOffset;
    void *UniqueProcess, *UniqueThread;
    ULONG MessageId;
    ULONG_PTR ClientViewSize;
} CSR_PORT_MSG_;
typedef struct {
    CSR_PORT_MSG_ Header;
    CSR_CAP_ *CaptureBuffer;
    ULONG ApiNumber;
    NTSTATUS_ ReturnValue;
    ULONG Reserved;
} CSR_API_MSG_;

static int all_byte(const BYTE *p, size_t n, BYTE v)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != v) return 0;
    return 1;
}

/* ---- 1. H42-IWA-05: i386 CALLBACK_DATA_CONTEXT on guest stack (< 2 GiB) ---- */
static volatile LONG g_apc_hits = 0;
static volatile int g_apc_bad = 0;

static void WINAPI apc_cbd_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    APC_CB_DATA_ *d = (APC_CB_DATA_ *)(uintptr_t)a2;
    if (a1 != (ULONG_PTR)0x11223344u || a3 != (ULONG_PTR)0x55667788u || !d) {
        g_apc_bad = 1;
    } else if (d->Parameter != (ULONG_PTR)0x99AABBCCu || !d->ContextRecord || d->Reserved0 || d->Reserved1) {
        g_apc_bad = 2;
    } else {
#ifndef _WIN64
        /* Non-LAA i386: both APC_CALLBACK_DATA and ContextRecord must be < 2 GiB and on guest stack. */
        uintptr_t da = (uintptr_t)d, ca = (uintptr_t)d->ContextRecord;
        uintptr_t sp_base = 0, sp_lim = 0;
        __asm__ volatile("movl %%fs:4, %0\n\tmovl %%fs:8, %1" : "=r"(sp_base), "=r"(sp_lim));
        if (da > 0x7FFEFFFFu || ca > 0x7FFEFFFFu) g_apc_bad = 3;
        else if (sp_base && sp_lim && (da < sp_lim || da + sizeof(*d) > sp_base || ca < sp_lim || ca + sizeof(CONTEXT) > sp_base))
            g_apc_bad = 4;
#endif
    }
    InterlockedIncrement(&g_apc_hits);
}

static void test_h42_iwa05_apc_cbd(HMODULE ntdll)
{
    typedef NTSTATUS_ (WINAPI *pQEx2_t)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *pTestAlert_t)(void);
    typedef NTSTATUS_ (WINAPI *pDelay_t)(BOOLEAN, LARGE_INTEGER *);
    pQEx2_t pQEx2 = (pQEx2_t)(void *)GetProcAddress(ntdll, "NtQueueApcThreadEx2");
    pTestAlert_t pTestAlert = (pTestAlert_t)(void *)GetProcAddress(ntdll, "NtTestAlert");
    pDelay_t pDelay = (pDelay_t)(void *)GetProcAddress(ntdll, "NtDelayExecution");
    CHECK(pQEx2 && pTestAlert && pDelay, "APC exports resolved");
    if (!pQEx2 || !pTestAlert || !pDelay) return;

    /* 1a: deliver via SleepEx(0, TRUE) */
    g_apc_hits = 0; g_apc_bad = 0;
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x00010000u, (void *)apc_cbd_cb,
                (ULONG_PTR)0x11223344u, (ULONG_PTR)0x99AABBCCu, (ULONG_PTR)0x55667788u) == ST_OK,
          "NtQueueApcThreadEx2(cbd) #1");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_apc_bad == 0, "APC cbd SleepEx hits=%ld bad=%d", (long)g_apc_hits, g_apc_bad);

    /* 1b: deliver via direct ntdll NtTestAlert (enters i386 SYSSTACK) */
    g_apc_hits = 0; g_apc_bad = 0;
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x00010000u, (void *)apc_cbd_cb,
                (ULONG_PTR)0x11223344u, (ULONG_PTR)0x99AABBCCu, (ULONG_PTR)0x55667788u) == ST_OK,
          "NtQueueApcThreadEx2(cbd) #2");
    pTestAlert();
    CHECK(g_apc_hits == 1 && g_apc_bad == 0, "APC cbd NtTestAlert hits=%ld bad=%d", (long)g_apc_hits, g_apc_bad);

    /* 1c: deliver via direct ntdll NtDelayExecution(TRUE, 0) (enters i386 SYSSTACK) */
    LARGE_INTEGER zero = { .QuadPart = 0 };
    g_apc_hits = 0; g_apc_bad = 0;
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x00010000u, (void *)apc_cbd_cb,
                (ULONG_PTR)0x11223344u, (ULONG_PTR)0x99AABBCCu, (ULONG_PTR)0x55667788u) == ST_OK,
          "NtQueueApcThreadEx2(cbd) #3");
    pDelay(TRUE, &zero);
    CHECK(g_apc_hits == 1 && g_apc_bad == 0, "APC cbd NtDelayExecution hits=%ld bad=%d", (long)g_apc_hits, g_apc_bad);
}

/* ---- 2. H42-IWA-06: NtCreateProfile{,Ex} & KTM probe/class/len-before-handle ---- */
static void test_h42_iwa06_precedence(HMODULE ntdll)
{
    typedef NTSTATUS_ (WINAPI *pCP_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *pCPEx_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, USHORT, void *);
    typedef NTSTATUS_ (WINAPI *pQInfo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pSInfo_t)(HANDLE, ULONG, const void *, ULONG);

    pCP_t pCP = (pCP_t)(void *)GetProcAddress(ntdll, "NtCreateProfile");
    pCPEx_t pCPEx = (pCPEx_t)(void *)GetProcAddress(ntdll, "NtCreateProfileEx");
    pQInfo_t pQTM = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationTransactionManager");
    pSInfo_t pSTM = (pSInfo_t)(void *)GetProcAddress(ntdll, "NtSetInformationTransactionManager");
    pQInfo_t pQRM = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationResourceManager");
    pSInfo_t pSRM = (pSInfo_t)(void *)GetProcAddress(ntdll, "NtSetInformationResourceManager");
    pQInfo_t pQTx = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationTransaction");
    pSInfo_t pSTx = (pSInfo_t)(void *)GetProcAddress(ntdll, "NtSetInformationTransaction");
    pQInfo_t pQEn = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationEnlistment");
    pSInfo_t pSEn = (pSInfo_t)(void *)GetProcAddress(ntdll, "NtSetInformationEnlistment");
    CHECK(pCP && pCPEx && pQTM && pSTM && pQRM && pSRM && pQTx && pSTx && pQEn && pSEn, "H42-IWA-06 exports resolved");
    if (!pCP || !pCPEx || !pQTM || !pSTM || !pQRM || !pSRM || !pQTx || !pSTx || !pQEn || !pSEn) return;

    HANDLE bad_h = (HANDLE)(ULONG_PTR)0xDEADBEEFu;
    HANDLE ph = NULL;
    ULONG buckets[128] = {0};
    GRP_AFF_ ga = { 1, 0, {0, 0, 0} };

    /* NtCreateProfile: buf probe & param/size checks MUST precede handle & SeSystemProfilePrivilege */
    CHECK(pCP(&ph, bad_h, (void *)0x10000, 4096, 6, NULL, sizeof buckets, 0, 1) == ST_ACCESS_VIOLATION,
          "NtCreateProfile bad_h + NULL buf -> AV");
    CHECK(pCP(&ph, NULL, (void *)0x10000, 4096, 6, NULL, sizeof buckets, 0, 1) == ST_ACCESS_VIOLATION,
          "NtCreateProfile NULL proc + NULL buf -> AV");
    CHECK(pCP(&ph, bad_h, (void *)0x10000, 0, 6, buckets, sizeof buckets, 0, 1) == ST_INVALID_PARAMETER,
          "NtCreateProfile bad_h + size==0 -> INVALID_PARAMETER");
    CHECK(pCP(&ph, NULL, (void *)0x10000, 4096, 1, buckets, sizeof buckets, 0, 1) == ST_INVALID_PARAMETER,
          "NtCreateProfile NULL proc + bucket_shift==1 -> INVALID_PARAMETER");
    CHECK(pCP(&ph, bad_h, (void *)0x10000, 4096, 6, buckets, sizeof buckets, 99, 1) == ST_INVALID_PARAMETER,
          "NtCreateProfile bad_h + source==99 -> INVALID_PARAMETER");
    CHECK(pCP(&ph, bad_h, (void *)0x10000, 4096, 6, buckets, 16, 0, 1) == ST_BUFFER_TOO_SMALL,
          "NtCreateProfile bad_h + small buf -> BUFFER_TOO_SMALL");
    CHECK(pCP(&ph, bad_h, (void *)0x10000, 4096, 6, buckets, 0, 0, 1) == ST_INVALID_PARAM_7,
          "NtCreateProfile bad_h + buf_size==0 -> INVALID_PARAMETER_7");

    /* NtCreateProfileEx: out probe before group_count, group_count & buf before handle */
    CHECK(pCPEx(NULL, bad_h, (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 0, &ga) == ST_ACCESS_VIOLATION,
          "NtCreateProfileEx NULL out + group_count==0 -> AV");
    CHECK(pCPEx(&ph, bad_h, (void *)0x10000, 4096, 6, buckets, sizeof buckets, 0, 0, &ga) == ST_INVALID_PARAMETER,
          "NtCreateProfileEx bad_h + group_count==0 -> INVALID_PARAMETER");
    CHECK(pCPEx(&ph, bad_h, (void *)0x10000, 4096, 6, NULL, sizeof buckets, 0, 1, &ga) == ST_ACCESS_VIOLATION,
          "NtCreateProfileEx bad_h + NULL buf -> AV");

    /* All 8 KTM Nt{Query,Set}Information*: invalid info_class & fixed lengths BEFORE handle lookup */
    BYTE buf[64] = {0};
    ULONG rl = 0;
    CHECK(pQTM(bad_h, 99, buf, sizeof buf, &rl) == ST_INVALID_INFO_CLASS, "QTM bad_h invalid class");
    CHECK(pQTM(GetCurrentProcess(), 99, buf, sizeof buf, &rl) == ST_INVALID_INFO_CLASS, "QTM wrong-type invalid class");
    rl = 0;
    CHECK(pQTM(bad_h, 0, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 24, "QTM bad_h cls0 short len rl=%lu", (unsigned long)rl);
    rl = 0;
    CHECK(pQTM(bad_h, 1, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 16, "QTM bad_h cls1 short len rl=%lu", (unsigned long)rl);
    rl = 0;
    CHECK(pQTM(bad_h, 4, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 8, "QTM bad_h cls4 short len rl=%lu", (unsigned long)rl);
    rl = 0;
    CHECK(pQTM(bad_h, 5, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 16, "QTM bad_h cls5 short len rl=%lu", (unsigned long)rl);

    CHECK(pSTM(bad_h, 99, buf, sizeof buf) == ST_INVALID_INFO_CLASS, "STM bad_h invalid class");
    CHECK(pSTM(bad_h, 4, buf, 4) == ST_INFO_LEN_MISMATCH, "STM bad_h cls4 short len");

    CHECK(pQRM(bad_h, 99, buf, sizeof buf, &rl) == ST_INVALID_INFO_CLASS, "QRM bad_h invalid class");
    CHECK(pSRM(bad_h, 99, buf, sizeof buf) == ST_INVALID_INFO_CLASS, "SRM bad_h invalid class");
    CHECK(pSRM(bad_h, 1, buf, 4) == ST_INFO_LEN_MISMATCH, "SRM bad_h cls1 bad len");

    CHECK(pQTx(bad_h, 99, buf, sizeof buf, &rl) == ST_INVALID_INFO_CLASS, "QTx bad_h invalid class");
    rl = 0;
    CHECK(pQTx(bad_h, 0, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 24, "QTx bad_h cls0 short len rl=%lu", (unsigned long)rl);
    rl = 0;
    CHECK(pQTx(bad_h, 3, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 32, "QTx bad_h cls3 short len rl=%lu", (unsigned long)rl);

    CHECK(pSTx(bad_h, 99, buf, sizeof buf) == ST_INVALID_INFO_CLASS, "STx bad_h invalid class");
    CHECK(pSTx(bad_h, 1, buf, 4) == ST_INFO_LEN_MISMATCH, "STx bad_h cls1 short len");
    CHECK(pSTx(bad_h, 4, buf, 2) == ST_INFO_LEN_MISMATCH, "STx bad_h cls4 short len");

    CHECK(pQEn(bad_h, 99, buf, sizeof buf, &rl) == ST_INVALID_INFO_CLASS, "QEn bad_h invalid class");
    rl = 0;
    CHECK(pQEn(bad_h, 0, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 48, "QEn bad_h cls0 short len rl=%lu", (unsigned long)rl);
    rl = 0;
    CHECK(pQEn(bad_h, 2, buf, 4, &rl) == ST_BUFFER_TOO_SMALL && rl == 48, "QEn bad_h cls2 short len rl=%lu", (unsigned long)rl);

    CHECK(pSEn(bad_h, 99, buf, sizeof buf) == ST_INVALID_INFO_CLASS, "SEn bad_h invalid class");
}

/* ---- 3. H42-IWA-07: ntdll_prof_enclave & ntdll_csr RW->RO & OOM/string parity ---- */
static void test_h42_iwa07_prof_csr(HMODULE ntdll, BYTE *rwro)
{
    typedef NTSTATUS_ (WINAPI *pCopyChunk_t)(HANDLE, HANDLE, HANDLE, IOSB_ *, ULONG, const int64_t *, const int64_t *, const ULONG *, const ULONG *, ULONG);
    typedef NTSTATUS_ (WINAPI *pShipAssert_t)(void **, ULONG *);
    typedef NTSTATUS_ (WINAPI *pSqmStr_t)(ULONG, const WCHAR *, ULONG);
    typedef NTSTATUS_ (WINAPI *pSqmDel_t)(ULONG);
    typedef NTSTATUS_ (WINAPI *pSqmProp_t)(ULONG, void *, ULONG *, ULONG);
    typedef CSR_CAP_ *(WINAPI *pCsrAlloc_t)(ULONG, ULONG);
    typedef void (WINAPI *pCsrFree_t)(CSR_CAP_ *);
    typedef ULONG (WINAPI *pCsrAllocPtr_t)(CSR_CAP_ *, ULONG, void **);
    typedef NTSTATUS_ (WINAPI *pCsrCall_t)(CSR_API_MSG_ *, CSR_CAP_ *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pApiSet_t)(const US_ *, US_ *);

    pCopyChunk_t pCopy = (pCopyChunk_t)(void *)GetProcAddress(ntdll, "NtCopyFileChunk");
    pShipAssert_t pShip = (pShipAssert_t)(void *)GetProcAddress(ntdll, "ShipAssertGetBufferInfo");
    pSqmStr_t pSqmStr = (pSqmStr_t)(void *)GetProcAddress(ntdll, "WinSqmCommonDatapointSetString");
    pSqmDel_t pSqmDel = (pSqmDel_t)(void *)GetProcAddress(ntdll, "WinSqmCommonDatapointDelete");
    pSqmProp_t pSqmProp = (pSqmProp_t)(void *)GetProcAddress(ntdll, "WinSqmGetInstrumentationProperty");
    pCsrAlloc_t pCsrAlloc = (pCsrAlloc_t)(void *)GetProcAddress(ntdll, "CsrAllocateCaptureBuffer");
    pCsrFree_t pCsrFree = (pCsrFree_t)(void *)GetProcAddress(ntdll, "CsrFreeCaptureBuffer");
    pCsrAllocPtr_t pCsrAllocPtr = (pCsrAllocPtr_t)(void *)GetProcAddress(ntdll, "CsrAllocateMessagePointer");
    pCsrCall_t pCsrCall = (pCsrCall_t)(void *)GetProcAddress(ntdll, "CsrClientCallServer");
    pApiSet_t pApiSet = (pApiSet_t)(void *)GetProcAddress(ntdll, "ApiSetQuerySchema");
    CHECK(pCopy && pShip && pSqmStr && pSqmDel && pSqmProp && pCsrAlloc && pCsrFree && pCsrAllocPtr && pCsrCall && pApiSet,
          "H42-IWA-07 exports resolved");
    if (!pCopy || !pShip || !pSqmStr || !pSqmDel || !pSqmProp || !pCsrAlloc || !pCsrFree || !pCsrAllocPtr || !pCsrCall || !pApiSet) return;

    /* NtCopyFileChunk: real copy + x64 IOSB padding preserved + RW->RO zero partial clobber */
    char tmpdir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(f1, sizeof f1, "%s\\h42_copy_src_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(f2, sizeof f2, "%s\\h42_copy_dst_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateFileA(f1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE hd = CreateFileA(f2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE, "temp files created");
    if (hs != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE) {
        const char payload[16] = "H42_COPY_CHUNK!";
        DWORD nw = 0;
        WriteFile(hs, payload, sizeof payload, &nw, NULL);
        IOSB_ iosb;
        memset(&iosb, 0xCC, sizeof iosb);
        int64_t off0 = 0;
        CHECK(pCopy(hs, hd, NULL, &iosb, sizeof payload, &off0, &off0, NULL, NULL, 0) == ST_OK, "NtCopyFileChunk ok");
        CHECK(iosb.Status == ST_OK && iosb.Information == sizeof payload, "NtCopyFileChunk iosb");
#ifdef _WIN64
        /* Padding bytes +4..+7 between Status and Information must remain 0xCC */
        CHECK(all_byte((const BYTE *)&iosb + 4, 4, 0xCC), "NtCopyFileChunk preserved x64 IOSB padding");
#endif
        /* RW->RO straddling IOSB */
        memset(rwro + 4096 - 4, 0xA5, 4);
        CHECK(pCopy(hs, hd, NULL, (IOSB_ *)(rwro + 4096 - 4), sizeof payload, &off0, &off0, NULL, NULL, 0) == ST_ACCESS_VIOLATION,
              "NtCopyFileChunk straddling IOSB -> AV");
        CHECK(all_byte(rwro + 4096 - 4, 4, 0xA5), "NtCopyFileChunk RW->RO zero partial clobber");

        CloseHandle(hs);
        CloseHandle(hd);
    }
    DeleteFileA(f1);
    DeleteFileA(f2);

    /* ShipAssertGetBufferInfo & WinSqmGetInstrumentationProperty RW->RO */
    memset(rwro + 4096 - 2, 0xA5, 2);
    CHECK(pShip(NULL, (ULONG *)(rwro + 4096 - 2)) == ST_ACCESS_VIOLATION, "ShipAssert straddling size -> AV");
    CHECK(all_byte(rwro + 4096 - 2, 2, 0xA5), "ShipAssert RW->RO zero clobber");
    CHECK(pSqmProp(0, NULL, (ULONG *)(rwro + 4096 - 2), 0) == ST_ACCESS_VIOLATION, "WinSqmProp straddling size -> AV");
    CHECK(all_byte(rwro + 4096 - 2, 2, 0xA5), "WinSqmProp RW->RO zero clobber");

    /* WinSqm long string (> 4096 chars, verifies no artificial cap & safe allocation) */
    WCHAR *long_s = (WCHAR *)malloc(6000 * sizeof(WCHAR));
    CHECK(long_s != NULL, "malloc long_s");
    if (long_s) {
        for (int i = 0; i < 5999; i++) long_s[i] = L'A';
        long_s[5999] = 0;
        CHECK(pSqmStr(0x4242u, long_s, 0) == ST_OK, "WinSqmCommonDatapointSetString 6000 chars");
        CHECK(pSqmDel(0x4242u) == ST_OK, "WinSqmCommonDatapointDelete");
        free(long_s);
    }

    /* CSR capture + CsrClientCallServer RW->RO + ApiSetQuerySchema RW->RO */
    CSR_CAP_ *cap = pCsrAlloc(2, 64);
    CHECK(cap != NULL, "CsrAllocateCaptureBuffer");
    if (cap) {
        void *p1 = NULL;
        ULONG got = pCsrAllocPtr(cap, 16, &p1);
        CHECK(got == 16 && p1 != NULL && cap->PointerCount == 1, "CsrAllocateMessagePointer ok");
        pCsrFree(cap);
    }
    memset(rwro + 4096 - 16, 0xA5, 16);
    CHECK(pCsrCall((CSR_API_MSG_ *)(rwro + 4096 - 16), NULL, 0x10001u, 0) == ST_ACCESS_VIOLATION,
          "CsrClientCallServer straddling RW->RO -> AV");
    CHECK(all_byte(rwro + 4096 - 16, 16, 0xA5), "CsrClientCallServer RW->RO zero clobber");

    WCHAR api_w[] = L"api-ms-win-core-heap-l1-1-0.dll";
    US_ api_us = { (USHORT)(wcslen(api_w) * 2), (USHORT)(sizeof api_w), api_w };
    WCHAR host_buf[64] = {0};
    US_ host_us = { 0, sizeof host_buf, host_buf };
    CHECK(pApiSet(&api_us, &host_us) == ST_OK && host_us.Length > 0, "ApiSetQuerySchema ok");
    memset(rwro + 4096 - 6, 0xA5, 6);
    US_ bad_host = { 0, 64, (WCHAR *)(rwro + 4096 - 6) };
    CHECK(pApiSet(&api_us, &bad_host) == ST_ACCESS_VIOLATION, "ApiSetQuerySchema straddling buf -> AV");
    CHECK(all_byte(rwro + 4096 - 6, 6, 0xA5), "ApiSetQuerySchema RW->RO zero clobber");
}

/* ---- 4. H42-IWA-08: KTM info syscalls RW->RO zero partial clobbers ---- */
static void test_h42_iwa08_ktm_rwro(HMODULE ntdll, BYTE *rwro)
{
    typedef NTSTATUS_ (WINAPI *pCrTM_t)(HANDLE *, DWORD, const OA_ *, const US_ *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pRecTM_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pCrRM_t)(HANDLE *, DWORD, HANDLE, const GUID *, const OA_ *, ULONG, const US_ *);
    typedef NTSTATUS_ (WINAPI *pCrTx_t)(HANDLE *, DWORD, const OA_ *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const US_ *);
    typedef NTSTATUS_ (WINAPI *pCrEn_t)(HANDLE *, DWORD, HANDLE, HANDLE, const OA_ *, ULONG, ULONG, void *);
    typedef NTSTATUS_ (WINAPI *pQInfo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pEnum_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

    pCrTM_t pCrTM = (pCrTM_t)(void *)GetProcAddress(ntdll, "NtCreateTransactionManager");
    pRecTM_t pRecTM = (pRecTM_t)(void *)GetProcAddress(ntdll, "NtRecoverTransactionManager");
    pCrRM_t pCrRM = (pCrRM_t)(void *)GetProcAddress(ntdll, "NtCreateResourceManager");
    pCrTx_t pCrTx = (pCrTx_t)(void *)GetProcAddress(ntdll, "NtCreateTransaction");
    pCrEn_t pCrEn = (pCrEn_t)(void *)GetProcAddress(ntdll, "NtCreateEnlistment");
    pQInfo_t pQTM = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationTransactionManager");
    pQInfo_t pQRM = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationResourceManager");
    pQInfo_t pQTx = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationTransaction");
    pQInfo_t pQEn = (pQInfo_t)(void *)GetProcAddress(ntdll, "NtQueryInformationEnlistment");
    pEnum_t pEnum = (pEnum_t)(void *)GetProcAddress(ntdll, "NtEnumerateTransactionObject");
    CHECK(pCrTM && pRecTM && pCrRM && pCrTx && pCrEn && pQTM && pQRM && pQTx && pQEn && pEnum, "KTM exports resolved");
    if (!pCrTM || !pRecTM || !pCrRM || !pCrTx || !pCrEn || !pQTM || !pQRM || !pQTx || !pQEn || !pEnum) return;

    HANDLE hTM = NULL, hRM = NULL, hTx = NULL, hEn = NULL;
    WCHAR desc_w[] = L"H42KtmDesc1234";
    US_ desc_us = { (USHORT)(wcslen(desc_w) * 2), (USHORT)(sizeof desc_w), desc_w };
    CHECK(pCrTM(&hTM, 0x000F003Fu, NULL, NULL, 1 /* VOLATILE */, 0) == ST_OK && hTM, "CreateTM");
    CHECK(pRecTM(hTM) == ST_OK, "RecoverTM");
    CHECK(pCrRM(&hRM, 0x001F007Fu, hTM, NULL, NULL, 0, &desc_us) == ST_OK && hRM, "CreateRM");
    CHECK(pCrTx(&hTx, 0x001F003Fu, NULL, NULL, hTM, 0, 0, 0, NULL, &desc_us) == ST_OK && hTx, "CreateTx");
    CHECK(pCrEn(&hEn, 0x001F001Fu, hRM, hTx, NULL, 0, 0x00000008u /* COMMIT */, NULL) == ST_OK && hEn, "CreateEn");

    ULONG rl = 0;
    /* Aligned 4-byte straddling boundary: rwro + 4096 - 12 (12 bytes RW, rest RO) */
    BYTE *straddle = rwro + 4096 - 12;

    memset(straddle, 0xA5, 12);
    CHECK(pQTM(hTM, 0, straddle, 24, &rl) == ST_ACCESS_VIOLATION, "QTM cls0 straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "QTM cls0 RW->RO zero clobber");

    memset(straddle, 0xA5, 12);
    CHECK(pQRM(hRM, 0, straddle, 64, &rl) == ST_ACCESS_VIOLATION, "QRM cls0 straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "QRM cls0 RW->RO zero clobber");

    memset(straddle, 0xA5, 12);
    CHECK(pQTx(hTx, 1, straddle, 64, &rl) == ST_ACCESS_VIOLATION, "QTx cls1 straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "QTx cls1 RW->RO zero clobber");

    memset(straddle, 0xA5, 12);
    CHECK(pQTx(hTx, 2, straddle, 64, &rl) == ST_ACCESS_VIOLATION, "QTx cls2 straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "QTx cls2 RW->RO zero clobber");

    memset(straddle, 0xA5, 12);
    CHECK(pQEn(hEn, 0, straddle, 48, &rl) == ST_ACCESS_VIOLATION, "QEn cls0 straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "QEn cls0 RW->RO zero clobber");

    memset(straddle, 0xA5, 12);
    CHECK(pEnum(NULL, 1, straddle, 64, &rl) == ST_ACCESS_VIOLATION, "EnumTxObj straddle -> AV");
    CHECK(all_byte(straddle, 12, 0xA5), "EnumTxObj RW->RO zero clobber");

    /* Valid queries still succeed */
    BYTE okbuf[128] = {0};
    CHECK(pQTM(hTM, 0, okbuf, 24, &rl) == ST_OK && rl == 24, "QTM cls0 ok");
    CHECK(pQRM(hRM, 0, okbuf, sizeof okbuf, &rl) == ST_OK && rl == 20 + desc_us.Length, "QRM cls0 ok");
    CHECK(pQTx(hTx, 1, okbuf, sizeof okbuf, &rl) == ST_OK && rl == 24 + desc_us.Length, "QTx cls1 ok");
    CHECK(pQEn(hEn, 0, okbuf, 48, &rl) == ST_OK && rl == 48, "QEn cls0 ok");
    memset(okbuf, 0, sizeof okbuf);
    CHECK(pEnum(NULL, 1, okbuf, sizeof okbuf, &rl) == ST_OK && rl >= 36, "EnumTxObj ok");

    CloseHandle(hEn);
    CloseHandle(hTx);
    CloseHandle(hRM);
    CloseHandle(hTM);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll loaded");
    if (!ntdll) return 1;

    BYTE *rwro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rwro != NULL, "VirtualAlloc rwro");
    if (!rwro) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(rwro + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO page");

    test_h42_iwa05_apc_cbd(ntdll);
    test_h42_iwa06_precedence(ntdll);
    test_h42_iwa07_prof_csr(ntdll, rwro);
    test_h42_iwa08_ktm_rwro(ntdll, rwro);

    VirtualFree(rwro, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_H42_P1_IWA_NT_CSR_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H42_P1_IWA_NT_CSR_1440 OK\n");
    return 0;
}
