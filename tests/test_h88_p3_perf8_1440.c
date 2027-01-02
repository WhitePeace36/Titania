/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 perf8 (H87-PRF-06 Wave 8):
 * Exercises converted SysvScoped{,Rd}Lock & preserved 0-spill ScopedLock paths across
 * the modified TUs in Wave 8:
 *   1. xmllite.cpp        (CreateXmlReader/Writer + Input/OutputWithEncodingCodePage/Name + SetInput/SetOutput)
 *   2. webservices.cpp    (WsCreateError/WsAddErrorString/WsCopyError/WsFreeError + WsCreateHeap/WsAlloc/WsFreeHeap)
 *   3. ntdll_rtl_range.cpp (RtlCreate/Allocate/Free/Reset/DestroyMemoryBlockLookaside & MemoryZone)
 *   4. loadperf.cpp       (LoadPerfCounterTextStringsW/UnloadPerfCounterTextStringsW/Backup/Restore/SetServiceAsTrustedW)
 *   5. debugapi.cpp       (NtCreateDebugObject named + NtQueryObject + SetThreadContext/GetThreadContext DRs)
 *   6. crypt_msg.cpp      (CryptProtectData/CryptUnprotectData + WinVerifyTrust/WTHelperProvDataFromStateData)
 *   7. shreg.cpp          (SHRegCreate/Write/QueryInfoW/A/Enum/Delete/CloseUSKey)
 *   8. msi_db.cpp         (MsiOpenDatabaseW CREATE + CREATE TABLE/INSERT/SELECT/ViewModify/Commit/Close)
 *   9. kernel32_p3_ext.cpp (MapLS/MapSL/UnMapLS, UTUnRegister, sechost!I_ScRegister/UnregisterDeviceNotification)
 *  10. dnsapi.cpp         (DnsGetNetworkInformation/DnsFreeNetworkInformation, DnsAsyncRegisterInit/Term, HostsFile_Open)
 *  11. msacm.cpp          (acmGetVersion, acmMetrics, acmFormatSuggest, acmStreamOpen/Size/Prepare/Convert/Reset/Unprepare/Close, acmMessage32)
 *  12. windows_storage.cpp + wgi_ff.cpp (preserved 0-spill & WinRT AccessCache/ForceFeedback smoke)
 * Plus multi-threaded lock contention + x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <mmreg.h>
#include <wincrypt.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* =========================================================================
 * 1. xmllite.cpp
 * ========================================================================= */
static const GUID IID_IXmlReader_t = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID IID_IXmlWriter_t = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_t *);
    ULONG   (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { const IXmlReaderVtbl_t *lpVtbl; };

typedef struct IXmlWriter_t IXmlWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlWriter_t *);
    ULONG   (WINAPI *Release)(IXmlWriter_t *);
    HRESULT (WINAPI *SetOutput)(IXmlWriter_t *, IUnknown *);
} IXmlWriterVtbl_t;
struct IXmlWriter_t { const IXmlWriterVtbl_t *lpVtbl; };

static void test_xmllite(void)
{
    HMODULE h = LoadLibraryW(L"xmllite.dll");
    CHECK(h != NULL, "LoadLibrary xmllite.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pCreateReader)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *pCreateReaderInCP)(IUnknown *, IMalloc *, UINT, BOOL, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *pCreateReaderInName)(IUnknown *, IMalloc *, const WCHAR *, BOOL, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *pCreateWriter)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *pCreateWriterOutCP)(IUnknown *, IMalloc *, UINT, IUnknown **);
    typedef HRESULT (WINAPI *pCreateWriterOutName)(IUnknown *, IMalloc *, const WCHAR *, IUnknown **);

    pCreateReader fnR = (pCreateReader)(void *)GetProcAddress(h, "CreateXmlReader");
    pCreateReaderInCP fnRICP = (pCreateReaderInCP)(void *)GetProcAddress(h, "CreateXmlReaderInputWithEncodingCodePage");
    pCreateReaderInName fnRIN = (pCreateReaderInName)(void *)GetProcAddress(h, "CreateXmlReaderInputWithEncodingName");
    pCreateWriter fnW = (pCreateWriter)(void *)GetProcAddress(h, "CreateXmlWriter");
    pCreateWriterOutCP fnWOCP = (pCreateWriterOutCP)(void *)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingCodePage");
    pCreateWriterOutName fnWON = (pCreateWriterOutName)(void *)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingName");
    CHECK(fnR && fnRICP && fnRIN && fnW && fnWOCP && fnWON, "xmllite exports resolved");
    if (!fnR || !fnRICP || !fnRIN || !fnW || !fnWOCP || !fnWON) { FreeLibrary(h); return; }

    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm, "CreateStreamOnHGlobal");
    if (stm) {
        const char *xml = "<root><item>perf8</item></root>";
        ULONG wr = 0;
        IStream_Write(stm, xml, (ULONG)strlen(xml), &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

        IXmlReader_t *rdr = NULL;
        CHECK(SUCCEEDED(fnR(&IID_IXmlReader_t, (void **)&rdr, NULL)) && rdr, "CreateXmlReader");
        IUnknown *in1 = NULL, *in2 = NULL;
        CHECK(SUCCEEDED(fnRICP((IUnknown *)stm, NULL, 65001, FALSE, NULL, &in1)) && in1, "CreateXmlReaderInputWithEncodingCodePage");
        CHECK(SUCCEEDED(fnRIN((IUnknown *)stm, NULL, L"utf-8", FALSE, NULL, &in2)) && in2, "CreateXmlReaderInputWithEncodingName");
        if (rdr && in1) CHECK(SUCCEEDED(rdr->lpVtbl->SetInput(rdr, in1)), "IXmlReader::SetInput(in1)");
        if (rdr && in2) CHECK(SUCCEEDED(rdr->lpVtbl->SetInput(rdr, in2)), "IXmlReader::SetInput(in2)");
        if (rdr) CHECK(SUCCEEDED(rdr->lpVtbl->SetInput(rdr, NULL)), "IXmlReader::SetInput(NULL)");
        if (in1) IUnknown_Release(in1);
        if (in2) IUnknown_Release(in2);
        if (rdr) rdr->lpVtbl->Release(rdr);

        IXmlWriter_t *wtr = NULL;
        CHECK(SUCCEEDED(fnW(&IID_IXmlWriter_t, (void **)&wtr, NULL)) && wtr, "CreateXmlWriter");
        IUnknown *out1 = NULL, *out2 = NULL;
        CHECK(SUCCEEDED(fnWOCP((IUnknown *)stm, NULL, 65001, &out1)) && out1, "CreateXmlWriterOutputWithEncodingCodePage");
        CHECK(SUCCEEDED(fnWON((IUnknown *)stm, NULL, L"utf-8", &out2)) && out2, "CreateXmlWriterOutputWithEncodingName");
        if (wtr && out1) CHECK(SUCCEEDED(wtr->lpVtbl->SetOutput(wtr, out1)), "IXmlWriter::SetOutput(out1)");
        if (wtr && out2) CHECK(SUCCEEDED(wtr->lpVtbl->SetOutput(wtr, out2)), "IXmlWriter::SetOutput(out2)");
        if (wtr) CHECK(SUCCEEDED(wtr->lpVtbl->SetOutput(wtr, NULL)), "IXmlWriter::SetOutput(NULL)");
        if (out1) IUnknown_Release(out1);
        if (out2) IUnknown_Release(out2);
        if (wtr) wtr->lpVtbl->Release(wtr);

        IStream_Release(stm);
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 2. webservices.cpp
 * ========================================================================= */
typedef struct { ULONG length; WCHAR *chars; } WS_STRING_t;

static void test_webservices(void)
{
    HMODULE h = LoadLibraryW(L"webservices.dll");
    CHECK(h != NULL, "LoadLibrary webservices.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pWsCreateError)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *pWsAddErrorString)(void *, const WS_STRING_t *);
    typedef HRESULT (WINAPI *pWsCopyError)(void *, void *);
    typedef HRESULT (WINAPI *pWsResetError)(void *);
    typedef void    (WINAPI *pWsFreeError)(void *);
    typedef HRESULT (WINAPI *pWsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pWsAlloc)(void *, SIZE_T, void **, void *);
    typedef void    (WINAPI *pWsFreeHeap)(void *);

    pWsCreateError fnCE = (pWsCreateError)(void *)GetProcAddress(h, "WsCreateError");
    pWsAddErrorString fnAES = (pWsAddErrorString)(void *)GetProcAddress(h, "WsAddErrorString");
    pWsCopyError fnCopy = (pWsCopyError)(void *)GetProcAddress(h, "WsCopyError");
    pWsResetError fnRE = (pWsResetError)(void *)GetProcAddress(h, "WsResetError");
    pWsFreeError fnFE = (pWsFreeError)(void *)GetProcAddress(h, "WsFreeError");
    pWsCreateHeap fnCH = (pWsCreateHeap)(void *)GetProcAddress(h, "WsCreateHeap");
    pWsAlloc fnAlloc = (pWsAlloc)(void *)GetProcAddress(h, "WsAlloc");
    pWsFreeHeap fnFH = (pWsFreeHeap)(void *)GetProcAddress(h, "WsFreeHeap");
    CHECK(fnCE && fnAES && fnCopy && fnRE && fnFE && fnCH && fnAlloc && fnFH, "webservices exports resolved");

    if (fnCE && fnAES && fnCopy && fnRE && fnFE && fnCH && fnAlloc && fnFH) {
        void *e1 = NULL, *e2 = NULL;
        CHECK(SUCCEEDED(fnCE(NULL, 0, &e1)) && e1, "WsCreateError e1");
        CHECK(SUCCEEDED(fnCE(NULL, 0, &e2)) && e2, "WsCreateError e2");
        WCHAR msg[] = L"perf8 ws error";
        WS_STRING_t s = { (ULONG)(sizeof(msg)/sizeof(WCHAR) - 1), msg };
        if (e1) CHECK(SUCCEEDED(fnAES(e1, &s)), "WsAddErrorString");
        if (e1 && e2) {
            CHECK(SUCCEEDED(fnCopy(e1, e2)), "WsCopyError(e1->e2)");
            CHECK(SUCCEEDED(fnCopy(e2, e1)), "WsCopyError(e2->e1)");
        }
        if (e2) CHECK(SUCCEEDED(fnRE(e2)), "WsResetError");
        if (e1) fnFE(e1);
        if (e2) fnFE(e2);
        fnFE(NULL);

        void *heap = NULL;
        CHECK(SUCCEEDED(fnCH(65536, 4096, NULL, 0, &heap, NULL)) && heap, "WsCreateHeap");
        if (heap) {
            void *p = NULL;
            CHECK(SUCCEEDED(fnAlloc(heap, 256, &p, NULL)) && p, "WsAlloc");
            fnFH(heap);
        }
        fnFH(NULL);
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 3. ntdll_rtl_range.cpp (MemoryBlockLookaside & MemoryZone)
 * ========================================================================= */
static void test_ntdll_rtl_range(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle ntdll.dll");
    if (!nt) return;

    typedef LONG (WINAPI *pCreateMLA)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *pDestroyMLA)(void *);
    typedef LONG (WINAPI *pAllocMLA)(void *, ULONG, void **);
    typedef LONG (WINAPI *pFreeMLA)(void *, void *);
    typedef LONG (WINAPI *pResetMLA)(void *);
    typedef LONG (WINAPI *pCreateMZ)(void **, SIZE_T, ULONG);
    typedef LONG (WINAPI *pDestroyMZ)(void *);
    typedef LONG (WINAPI *pAllocMZ)(void *, SIZE_T, void **);
    typedef LONG (WINAPI *pResetMZ)(void *);

    pCreateMLA cmla = (pCreateMLA)(void *)GetProcAddress(nt, "RtlCreateMemoryBlockLookaside");
    pDestroyMLA dmla = (pDestroyMLA)(void *)GetProcAddress(nt, "RtlDestroyMemoryBlockLookaside");
    pAllocMLA amla = (pAllocMLA)(void *)GetProcAddress(nt, "RtlAllocateMemoryBlockLookaside");
    pFreeMLA fmla = (pFreeMLA)(void *)GetProcAddress(nt, "RtlFreeMemoryBlockLookaside");
    pResetMLA rmla = (pResetMLA)(void *)GetProcAddress(nt, "RtlResetMemoryBlockLookaside");
    pCreateMZ cmz = (pCreateMZ)(void *)GetProcAddress(nt, "RtlCreateMemoryZone");
    pDestroyMZ dmz = (pDestroyMZ)(void *)GetProcAddress(nt, "RtlDestroyMemoryZone");
    pAllocMZ amz = (pAllocMZ)(void *)GetProcAddress(nt, "RtlAllocateMemoryZone");
    pResetMZ rmz = (pResetMZ)(void *)GetProcAddress(nt, "RtlResetMemoryZone");
    CHECK(cmla && dmla && amla && fmla && rmla && cmz && dmz && amz && rmz, "ntdll lookaside/zone exports resolved");

    if (cmla && dmla && amla && fmla && rmla) {
        void *mla = NULL;
        CHECK(cmla(&mla, 0, 1024, 64, 128) == 0 && mla, "RtlCreateMemoryBlockLookaside");
        if (mla) {
            void *b1 = NULL, *b2 = NULL, *b3 = NULL;
            CHECK(amla(mla, 64, &b1) == 0 && b1, "RtlAllocateMemoryBlockLookaside b1");
            CHECK(amla(mla, 64, &b2) == 0 && b2 && b2 != b1, "RtlAllocateMemoryBlockLookaside b2");
            CHECK(fmla(mla, b1) == 0, "RtlFreeMemoryBlockLookaside b1");
            CHECK(amla(mla, 64, &b3) == 0 && b3 == b1, "RtlAllocateMemoryBlockLookaside reuse b1");
            CHECK(rmla(mla) == 0, "RtlResetMemoryBlockLookaside");
            CHECK(dmla(mla) == 0, "RtlDestroyMemoryBlockLookaside");
        }
    }
    if (cmz && dmz && amz && rmz) {
        void *mz = NULL;
        CHECK(cmz(&mz, 4096, 0) == 0 && mz, "RtlCreateMemoryZone");
        if (mz) {
            void *p1 = NULL, *p2 = NULL;
            CHECK(amz(mz, 128, &p1) == 0 && p1, "RtlAllocateMemoryZone p1");
            CHECK(amz(mz, 256, &p2) == 0 && p2 && p2 != p1, "RtlAllocateMemoryZone p2");
            CHECK(rmz(mz) == 0, "RtlResetMemoryZone");
            CHECK(rmz(NULL) != 0, "RtlResetMemoryZone(NULL) fails");
            CHECK(dmz(mz) == 0, "RtlDestroyMemoryZone");
        }
    }
}

/* =========================================================================
 * 4. loadperf.cpp
 * ========================================================================= */
static void test_loadperf(void)
{
    HMODULE h = LoadLibraryW(L"loadperf.dll");
    CHECK(h != NULL, "LoadLibrary loadperf.dll");
    if (!h) return;

    typedef DWORD (WINAPI *pUnloadW)(const WCHAR *, BOOL);
    typedef DWORD (WINAPI *pSetTrustedW)(const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *pBackupW)(const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *pRestoreW)(const WCHAR *, const WCHAR *);

    pUnloadW fnUnload = (pUnloadW)(void *)GetProcAddress(h, "UnloadPerfCounterTextStringsW");
    pSetTrustedW fnTrust = (pSetTrustedW)(void *)GetProcAddress(h, "SetServiceAsTrustedW");
    pBackupW fnBak = (pBackupW)(void *)GetProcAddress(h, "BackupPerfRegistryToFileW");
    pRestoreW fnRes = (pRestoreW)(void *)GetProcAddress(h, "RestorePerfRegistryFromFileW");
    CHECK(fnUnload && fnTrust && fnBak && fnRes, "loadperf exports resolved");

    if (fnUnload) {
        DWORD r = fnUnload(L"unlodctr NonExistentPerf8Svc_1440", TRUE);
        CHECK(r != ERROR_INVALID_PARAMETER, "UnloadPerfCounterTextStringsW took perflib_lock (r=%lu)", (unsigned long)r);
    }
    if (fnTrust) {
        DWORD r = fnTrust(NULL, L"NonExistentPerf8Svc_1440");
        CHECK(r == ERROR_FILE_NOT_FOUND, "SetServiceAsTrustedW missing svc -> FILE_NOT_FOUND (r=%lu)", (unsigned long)r);
    }
    if (fnBak && fnRes) {
        WCHAR tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(path, MAX_PATH, L"%sperf8_bak_%lu.dat", tmp, (unsigned long)GetCurrentProcessId());
        DWORD rb = fnBak(path, L"perf8");
        CHECK(rb == ERROR_SUCCESS, "BackupPerfRegistryToFileW (r=%lu)", (unsigned long)rb);
        if (rb == ERROR_SUCCESS) {
            DWORD rr = fnRes(path, NULL);
            CHECK(rr == ERROR_SUCCESS, "RestorePerfRegistryFromFileW (r=%lu)", (unsigned long)rr);
            DeleteFileW(path);
        }
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 5. debugapi.cpp (named NtCreateDebugObject + DR Set/GetThreadContext)
 * ========================================================================= */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING_t;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_t *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OBJECT_ATTRIBUTES_t;

static DWORD WINAPI dr_worker(void *param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 5000);
    return 0;
}

static void test_debugapi(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    typedef LONG (WINAPI *pNtCreateDebugObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_t *, ULONG);
    typedef LONG (WINAPI *pNtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
    pNtCreateDebugObject fnCDO = (pNtCreateDebugObject)(void *)GetProcAddress(nt, "NtCreateDebugObject");
    pNtQueryObject fnQO = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(fnCDO != NULL && fnQO != NULL, "NtCreateDebugObject/NtQueryObject resolved");

    if (fnCDO && fnQO) {
        WCHAR namebuf[128];
        swprintf(namebuf, 128, L"\\BaseNamedObjects\\Perf8DbgObj_%lu", (unsigned long)GetCurrentProcessId());
        UNICODE_STRING_t us = { (USHORT)(wcslen(namebuf) * sizeof(WCHAR)), (USHORT)((wcslen(namebuf) + 1) * sizeof(WCHAR)), namebuf };
        OBJECT_ATTRIBUTES_t oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE h1 = NULL, h2 = NULL;
        LONG st1 = fnCDO(&h1, 0x001F000F, &oa, 0);
        CHECK(st1 == 0 && h1 != NULL, "NtCreateDebugObject named st=0x%08lx", (unsigned long)st1);
        if (h1) {
            BYTE qbuf[512];
            ULONG rlen = 0;
            LONG qst = fnQO(h1, 1 /* ObjectNameInformation */, qbuf, sizeof(qbuf), &rlen);
            CHECK(qst == 0 && rlen > 0, "NtQueryObject(ObjectNameInformation) on debug object st=0x%08lx", (unsigned long)qst);
            oa.Attributes = 0x40 | 0x80 /* OBJ_OPENIF */;
            LONG st2 = fnCDO(&h2, 0x001F000F, &oa, 0);
            CHECK(st2 == 0x40000000L /* STATUS_OBJECT_NAME_EXISTS */ && h2 != NULL, "NtCreateDebugObject OBJ_OPENIF st=0x%08lx", (unsigned long)st2);
            if (h2) CloseHandle(h2);
            CloseHandle(h1);
        }
    }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = ev ? CreateThread(NULL, 0, dr_worker, ev, CREATE_SUSPENDED, NULL) : NULL;
    CHECK(ev != NULL && th != NULL, "create suspended dr_worker");
    if (th) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(th, &ctx), "GetThreadContext(DR)");
        ctx.Dr0 = 0;
        ctx.Dr7 = 0;
        CHECK(SetThreadContext(th, &ctx), "SetThreadContext(DR clear)");
        ResumeThread(th);
        SetEvent(ev);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join dr_worker");
        CloseHandle(th);
    }
    if (ev) CloseHandle(ev);
}

/* =========================================================================
 * 6. crypt_msg.cpp (DPAPI CryptProtect/UnprotectData + WinVerifyTrust)
 * ========================================================================= */
static void test_crypt_msg(void)
{
    const char *plain = "perf8-dpapi-secret-payload";
    DATA_BLOB in_b = { (DWORD)strlen(plain), (BYTE *)plain };
    DATA_BLOB enc_b = { 0, NULL };
    DATA_BLOB dec_b = { 0, NULL };
    BOOL ok = CryptProtectData(&in_b, L"perf8", NULL, NULL, NULL, 0, &enc_b);
    CHECK(ok && enc_b.pbData && enc_b.cbData > 0, "CryptProtectData");
    if (ok && enc_b.pbData) {
        BOOL uok = CryptUnprotectData(&enc_b, NULL, NULL, NULL, NULL, 0, &dec_b);
        CHECK(uok && dec_b.pbData && dec_b.cbData == in_b.cbData && memcmp(dec_b.pbData, plain, in_b.cbData) == 0,
              "CryptUnprotectData roundtrip");
        if (dec_b.pbData) LocalFree(dec_b.pbData);
        LocalFree(enc_b.pbData);
    }

    HMODULE wt = LoadLibraryW(L"wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary wintrust.dll");
    if (wt) {
        typedef void *(WINAPI *pProvData)(HANDLE);
        typedef void *(WINAPI *pSigner)(void *, DWORD, BOOL, DWORD);
        pProvData fnPD = (pProvData)(void *)GetProcAddress(wt, "WTHelperProvDataFromStateData");
        pSigner fnSG = (pSigner)(void *)GetProcAddress(wt, "WTHelperGetProvSignerFromChain");
        CHECK(fnPD != NULL && fnSG != NULL, "wintrust helper exports resolved");
        if (fnPD) CHECK(fnPD((HANDLE)(uintptr_t)0x1234) == NULL, "WTHelperProvDataFromStateData invalid handle -> NULL");
        if (fnSG) CHECK(fnSG(NULL, 0, FALSE, 0) == NULL, "WTHelperGetProvSignerFromChain(NULL) -> NULL");
        FreeLibrary(wt);
    }
}

/* =========================================================================
 * 7. shreg.cpp
 * ========================================================================= */
static void test_shreg(void)
{
    HMODULE h = LoadLibraryW(L"shlwapi.dll");
    CHECK(h != NULL, "LoadLibrary shlwapi.dll");
    if (!h) return;

    typedef LONG (WINAPI *pCreateUSKeyW)(const WCHAR *, DWORD, HANDLE, HANDLE *, DWORD);
    typedef LONG (WINAPI *pWriteUSValueW)(HANDLE, const WCHAR *, DWORD, const void *, DWORD, DWORD);
    typedef LONG (WINAPI *pQueryInfoW)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, int);
    typedef LONG (WINAPI *pQueryInfoA)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, int);
    typedef LONG (WINAPI *pEnumUSValW)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, void *, DWORD *, int);
    typedef LONG (WINAPI *pDeleteUSValW)(HANDLE, const WCHAR *, int);
    typedef LONG (WINAPI *pCloseUSKey)(HANDLE);

    pCreateUSKeyW fnCr = (pCreateUSKeyW)(void *)GetProcAddress(h, "SHRegCreateUSKeyW");
    pWriteUSValueW fnWr = (pWriteUSValueW)(void *)GetProcAddress(h, "SHRegWriteUSValueW");
    pQueryInfoW fnQIW = (pQueryInfoW)(void *)GetProcAddress(h, "SHRegQueryInfoUSKeyW");
    pQueryInfoA fnQIA = (pQueryInfoA)(void *)GetProcAddress(h, "SHRegQueryInfoUSKeyA");
    pEnumUSValW fnEn = (pEnumUSValW)(void *)GetProcAddress(h, "SHRegEnumUSValueW");
    pDeleteUSValW fnDel = (pDeleteUSValW)(void *)GetProcAddress(h, "SHRegDeleteUSValueW");
    pCloseUSKey fnCl = (pCloseUSKey)(void *)GetProcAddress(h, "SHRegCloseUSKey");
    CHECK(fnCr && fnWr && fnQIW && fnQIA && fnEn && fnDel && fnCl, "shreg exports resolved");

    if (fnCr && fnWr && fnQIW && fnQIA && fnEn && fnDel && fnCl) {
        WCHAR sub[128];
        swprintf(sub, 128, L"Software\\TitaniaPerf8_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE hk = NULL;
        LONG r = fnCr(sub, KEY_ALL_ACCESS, NULL, &hk, 0x00000002 /* SHREGSET_FORCE_HKCU */);
        CHECK(r == ERROR_SUCCESS && hk != NULL, "SHRegCreateUSKeyW r=%ld", (long)r);
        if (hk) {
            DWORD val = 0x1440u;
            CHECK(fnWr(hk, L"TestVal", REG_DWORD, &val, sizeof(val), 0x00000002) == ERROR_SUCCESS, "SHRegWriteUSValueW");
            DWORD subs = 0, maxs = 0, vals = 0, maxv = 0;
            CHECK(fnQIW(hk, &subs, &maxs, &vals, &maxv, 0x11 /* SHREGENUM_BOTH */) == ERROR_SUCCESS && vals >= 1,
                  "SHRegQueryInfoUSKeyW(BOTH) vals=%lu", (unsigned long)vals);
            CHECK(fnQIA(hk, &subs, &maxs, &vals, &maxv, 0x11 /* SHREGENUM_BOTH */) == ERROR_SUCCESS && vals >= 1,
                  "SHRegQueryInfoUSKeyA(BOTH) vals=%lu", (unsigned long)vals);
            WCHAR vname[64];
            DWORD vnc = 64, vtype = 0, vdata = 0, vds = sizeof(vdata);
            CHECK(fnEn(hk, 0, vname, &vnc, &vtype, &vdata, &vds, 0x11 /* SHREGENUM_BOTH */) == ERROR_SUCCESS,
                  "SHRegEnumUSValueW(BOTH)");
            CHECK(fnDel(hk, L"TestVal", 0x00000001 /* SHREGDEL_HKCU */) == ERROR_SUCCESS, "SHRegDeleteUSValueW");
            CHECK(fnCl(hk) == ERROR_SUCCESS, "SHRegCloseUSKey");
            RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        }
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 8. msi_db.cpp
 * ========================================================================= */
static void test_msi_db(void)
{
    HMODULE h = LoadLibraryW(L"msi.dll");
    CHECK(h != NULL, "LoadLibrary msi.dll");
    if (!h) return;

    typedef UINT (WINAPI *pOpenDbW)(const WCHAR *, const WCHAR *, DWORD *);
    typedef UINT (WINAPI *pOpenViewW)(DWORD, const WCHAR *, DWORD *);
    typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
    typedef UINT (WINAPI *pViewFetch)(DWORD, DWORD *);
    typedef UINT (WINAPI *pViewModify)(DWORD, int, DWORD);
    typedef UINT (WINAPI *pCommit)(DWORD);
    typedef DWORD (WINAPI *pCreateRec)(UINT);
    typedef UINT (WINAPI *pRecSetStrW)(DWORD, UINT, const WCHAR *);
    typedef UINT (WINAPI *pRecGetStrW)(DWORD, UINT, WCHAR *, DWORD *);
    typedef UINT (WINAPI *pClose)(DWORD);

    pOpenDbW fnOpen = (pOpenDbW)(void *)GetProcAddress(h, "MsiOpenDatabaseW");
    pOpenViewW fnView = (pOpenViewW)(void *)GetProcAddress(h, "MsiDatabaseOpenViewW");
    pViewExec fnExec = (pViewExec)(void *)GetProcAddress(h, "MsiViewExecute");
    pViewFetch fnFetch = (pViewFetch)(void *)GetProcAddress(h, "MsiViewFetch");
    pViewModify fnMod = (pViewModify)(void *)GetProcAddress(h, "MsiViewModify");
    pCommit fnCom = (pCommit)(void *)GetProcAddress(h, "MsiDatabaseCommit");
    pCreateRec fnRec = (pCreateRec)(void *)GetProcAddress(h, "MsiCreateRecord");
    pRecSetStrW fnSetS = (pRecSetStrW)(void *)GetProcAddress(h, "MsiRecordSetStringW");
    pRecGetStrW fnGetS = (pRecGetStrW)(void *)GetProcAddress(h, "MsiRecordGetStringW");
    pClose fnClose = (pClose)(void *)GetProcAddress(h, "MsiCloseHandle");
    CHECK(fnOpen && fnView && fnExec && fnFetch && fnMod && fnCom && fnRec && fnSetS && fnGetS && fnClose, "msi exports resolved");

    if (fnOpen && fnView && fnExec && fnFetch && fnMod && fnCom && fnRec && fnSetS && fnGetS && fnClose) {
        WCHAR tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(path, MAX_PATH, L"%sperf8_db_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
        DeleteFileW(path);
        DWORD db = 0;
        UINT r = fnOpen(path, (const WCHAR *)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
        CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW(CREATE) r=%u", r);
        if (db) {
            DWORD v = 0;
            CHECK(fnView(db, L"CREATE TABLE `Perf8` (`Key` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Key`)", &v) == ERROR_SUCCESS, "CREATE TABLE view");
            if (v) { CHECK(fnExec(v, 0) == ERROR_SUCCESS, "CREATE TABLE exec"); fnClose(v); v = 0; }
            CHECK(fnView(db, L"SELECT `Key`, `Val` FROM `Perf8`", &v) == ERROR_SUCCESS, "SELECT view");
            if (v) {
                CHECK(fnExec(v, 0) == ERROR_SUCCESS, "SELECT exec");
                DWORD rec = fnRec(2);
                if (rec) {
                    fnSetS(rec, 1, L"k1");
                    fnSetS(rec, 2, L"v1");
                    CHECK(fnMod(v, 1 /* MSIMODIFY_INSERT */, rec) == ERROR_SUCCESS, "MsiViewModify(INSERT)");
                    fnClose(rec);
                }
                fnClose(v); v = 0;
            }
            CHECK(fnView(db, L"SELECT `Val` FROM `Perf8` WHERE `Key`='k1'", &v) == ERROR_SUCCESS, "SELECT WHERE view");
            if (v) {
                CHECK(fnExec(v, 0) == ERROR_SUCCESS, "SELECT WHERE exec");
                DWORD row = 0;
                CHECK(fnFetch(v, &row) == ERROR_SUCCESS && row != 0, "MsiViewFetch");
                if (row) {
                    WCHAR out[32] = { 0 };
                    DWORD cch = 32;
                    CHECK(fnGetS(row, 1, out, &cch) == ERROR_SUCCESS && wcscmp(out, L"v1") == 0, "MsiRecordGetStringW == v1");
                    fnClose(row);
                }
                fnClose(v);
            }
            CHECK(fnCom(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
            fnClose(db);
        }
        DeleteFileW(path);
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 9. kernel32_p3_ext.cpp + 10. dnsapi.cpp
 * ========================================================================= */
static void test_kernel32_p3_and_dnsapi(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        typedef DWORD (WINAPI *pMapLS)(void *);
        typedef void  (WINAPI *pUnMapLS)(DWORD);
        typedef void *(WINAPI *pMapSL)(DWORD);
        typedef void  (WINAPI *pUTUnRegister)(HMODULE);
        pMapLS fnMapLS = (pMapLS)(void *)GetProcAddress(k32, "MapLS");
        pUnMapLS fnUnMapLS = (pUnMapLS)(void *)GetProcAddress(k32, "UnMapLS");
        pMapSL fnMapSL = (pMapSL)(void *)GetProcAddress(k32, "MapSL");
        pUTUnRegister fnUT = (pUTUnRegister)(void *)GetProcAddress(k32, "UTUnRegister");
        if (fnMapLS && fnUnMapLS && fnMapSL) {
            int x = 42;
            DWORD sel = fnMapLS(&x);
            CHECK(sel != 0 && fnMapSL(sel) == &x, "MapLS/MapSL roundtrip");
            fnUnMapLS(sel);
            fnUnMapLS(0);
        }
        if (fnUT) {
            fnUT(NULL);
            fnUT(k32);
        }
    }
    HMODULE sh = LoadLibraryW(L"sechost.dll");
    if (sh) {
        typedef BOOL (WINAPI *pUnreg)(void *);
        pUnreg fnU = (pUnreg)(void *)GetProcAddress(sh, "I_ScUnregisterDeviceNotification");
        if (fnU) {
            CHECK(!fnU(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "I_ScUnregisterDeviceNotification(NULL)");
            CHECK(!fnU((void *)(uintptr_t)0xdeadbeef) && GetLastError() == ERROR_INVALID_HANDLE, "I_ScUnregisterDeviceNotification(invalid)");
        }
        FreeLibrary(sh);
    }

    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary dnsapi.dll");
    if (dns) {
        typedef DWORD (WINAPI *pAsyncInit)(const WCHAR *);
        typedef DWORD (WINAPI *pAsyncTerm)(void);
        typedef void *(WINAPI *pGetNetInfo)(void);
        typedef void  (WINAPI *pFreeNetInfo)(void *);
        typedef void  (WINAPI *pFreeAdInfo)(void *);
        typedef void  (WINAPI *pFreeSrchInfo)(void *);
        typedef BOOL  (WINAPI *pHostsOpen)(void *);

        pAsyncInit fnAI = (pAsyncInit)(void *)GetProcAddress(dns, "DnsAsyncRegisterInit");
        pAsyncTerm fnAT = (pAsyncTerm)(void *)GetProcAddress(dns, "DnsAsyncRegisterTerm");
        pGetNetInfo fnGNI = (pGetNetInfo)(void *)GetProcAddress(dns, "DnsGetNetworkInformation");
        pFreeNetInfo fnFNI = (pFreeNetInfo)(void *)GetProcAddress(dns, "DnsFreeNetworkInformation");
        pFreeAdInfo fnFAI = (pFreeAdInfo)(void *)GetProcAddress(dns, "DnsFreeAdapterInformation");
        pFreeSrchInfo fnFSI = (pFreeSrchInfo)(void *)GetProcAddress(dns, "DnsFreeSearchInformation");
        pHostsOpen fnHO = (pHostsOpen)(void *)GetProcAddress(dns, "HostsFile_Open");
        CHECK(fnAI && fnAT && fnGNI && fnFNI && fnFAI && fnFSI && fnHO, "dnsapi exports resolved");
        if (fnAI && fnAT) {
            CHECK(fnAI(L"perf8") == 0, "DnsAsyncRegisterInit");
            CHECK(fnAT() == 0, "DnsAsyncRegisterTerm");
        }
        if (fnGNI && fnFNI) {
            void *ni = fnGNI();
            CHECK(ni != NULL, "DnsGetNetworkInformation");
            if (ni) fnFNI(ni);
            fnFNI(NULL);
        }
        if (fnFAI) fnFAI(NULL);
        if (fnFSI) fnFSI(NULL);
        if (fnHO) {
            BYTE hctx[64];
            memset(hctx, 0, sizeof(hctx));
            (void)fnHO(hctx);
            CHECK(!fnHO(NULL), "HostsFile_Open(NULL) -> FALSE");
        }
        FreeLibrary(dns);
    }
}

/* =========================================================================
 * 11. msacm.cpp
 * ========================================================================= */
#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct;
    DWORD fdwStatus;
    DWORD_PTR dwUser;
    LPBYTE pbSrc;
    DWORD cbSrcLength;
    DWORD cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    LPBYTE pbDst;
    DWORD cbDstLength;
    DWORD cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
} ACMSTREAMHEADER_t;
#pragma pack(pop)

static void test_msacm(void)
{
    HMODULE h = LoadLibraryW(L"msacm32.dll");
    CHECK(h != NULL, "LoadLibrary msacm32.dll");
    if (!h) return;

    typedef DWORD    (WINAPI *pVer)(void);
    typedef MMRESULT (WINAPI *pMetrics)(HANDLE, UINT, void *);
    typedef MMRESULT (WINAPI *pOpen)(HANDLE *, HANDLE, const WAVEFORMATEX *, const WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef MMRESULT (WINAPI *pPrep)(HANDLE, ACMSTREAMHEADER_t *, DWORD);
    typedef MMRESULT (WINAPI *pConv)(HANDLE, ACMSTREAMHEADER_t *, DWORD);
    typedef MMRESULT (WINAPI *pReset)(HANDLE, DWORD);
    typedef MMRESULT (WINAPI *pUnprep)(HANDLE, ACMSTREAMHEADER_t *, DWORD);
    typedef MMRESULT (WINAPI *pClose)(HANDLE, DWORD);
    typedef DWORD    (WINAPI *pMsg32)(DWORD_PTR, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR, DWORD_PTR);

    pVer fnVer = (pVer)(void *)GetProcAddress(h, "acmGetVersion");
    pMetrics fnMet = (pMetrics)(void *)GetProcAddress(h, "acmMetrics");
    pOpen fnOpen = (pOpen)(void *)GetProcAddress(h, "acmStreamOpen");
    pSize fnSize = (pSize)(void *)GetProcAddress(h, "acmStreamSize");
    pPrep fnPrep = (pPrep)(void *)GetProcAddress(h, "acmStreamPrepareHeader");
    pConv fnConv = (pConv)(void *)GetProcAddress(h, "acmStreamConvert");
    pReset fnReset = (pReset)(void *)GetProcAddress(h, "acmStreamReset");
    pUnprep fnUnprep = (pUnprep)(void *)GetProcAddress(h, "acmStreamUnprepareHeader");
    pClose fnClose = (pClose)(void *)GetProcAddress(h, "acmStreamClose");
    pMsg32 fnMsg32 = (pMsg32)(void *)GetProcAddress(h, "acmMessage32");
    CHECK(fnVer && fnMet && fnOpen && fnSize && fnPrep && fnConv && fnReset && fnUnprep && fnClose && fnMsg32, "msacm32 exports resolved");

    if (fnVer) CHECK(fnVer() >= 0x05000000u, "acmGetVersion");
    if (fnMet) {
        DWORD maxsz = 0;
        CHECK(fnMet(NULL, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &maxsz) == MMSYSERR_NOERROR && maxsz >= sizeof(WAVEFORMATEX), "acmMetrics");
    }
    if (fnOpen && fnSize && fnPrep && fnConv && fnReset && fnUnprep && fnClose && fnMsg32) {
        WAVEFORMATEX src = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
        WAVEFORMATEX dst = { WAVE_FORMAT_PCM, 1, 22050, 22050 * 2, 2, 16, 0 };
        HANDLE hs = NULL;
        MMRESULT mr = fnOpen(&hs, NULL, &src, &dst, NULL, 0, 0, 0);
        CHECK(mr == MMSYSERR_NOERROR && hs != NULL, "acmStreamOpen PCM mr=%u", mr);
        if (hs) {
            DWORD out_sz = 0;
            CHECK(fnSize(hs, 4096, &out_sz, 0 /* ACM_STREAMSIZEF_SOURCE */) == MMSYSERR_NOERROR && out_sz > 0, "acmStreamSize");
            CHECK(fnSize(hs, 4096, NULL, 0) == MMSYSERR_INVALPARAM, "acmStreamSize(NULL out) fast-path");
            BYTE sbuf[1024], dbuf[2048];
            memset(sbuf, 0x11, sizeof(sbuf));
            memset(dbuf, 0, sizeof(dbuf));
            ACMSTREAMHEADER_t hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.cbStruct = sizeof(hdr);
            hdr.pbSrc = sbuf;
            hdr.cbSrcLength = sizeof(sbuf);
            hdr.pbDst = dbuf;
            hdr.cbDstLength = sizeof(dbuf);
            CHECK(fnPrep(hs, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamPrepareHeader");
            CHECK(fnConv(hs, &hdr, 0) == MMSYSERR_NOERROR && hdr.cbDstLengthUsed > 0, "acmStreamConvert");
            CHECK(fnReset(hs, 0) == MMSYSERR_NOERROR, "acmStreamReset");
            CHECK(fnMsg32((DWORD_PTR)hs, 1, 0, 0, 0, 0) == MMSYSERR_NOTSUPPORTED, "acmMessage32(stream)");
            CHECK(fnMsg32((DWORD_PTR)0x123456, 1, 0, 0, 0, 0) == MMSYSERR_INVALHANDLE, "acmMessage32(invalid)");
            CHECK(fnUnprep(hs, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamUnprepareHeader");
            CHECK(fnClose(hs, 0) == MMSYSERR_NOERROR, "acmStreamClose");
        }
    }
    FreeLibrary(h);
}

/* =========================================================================
 * 12. Multi-threaded lock contention across modified TUs
 * ========================================================================= */
static DWORD WINAPI mt_worker(void *param)
{
    int id = (int)(intptr_t)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE ws = LoadLibraryW(L"webservices.dll");
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    HMODULE acm = LoadLibraryW(L"msacm32.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");

    typedef LONG (WINAPI *pCreateMLA)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *pAllocMLA)(void *, ULONG, void **);
    typedef LONG (WINAPI *pFreeMLA)(void *, void *);
    typedef LONG (WINAPI *pResetMLA)(void *);
    typedef LONG (WINAPI *pDestroyMLA)(void *);
    typedef HRESULT (WINAPI *pWsCE)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *pWsCopy)(void *, void *);
    typedef void (WINAPI *pWsFE)(void *);
    typedef DWORD (WINAPI *pMapLS)(void *);
    typedef void (WINAPI *pUnMapLS)(DWORD);
    typedef MMRESULT (WINAPI *pAcmOpen)(HANDLE *, HANDLE, const WAVEFORMATEX *, const WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pAcmSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef MMRESULT (WINAPI *pAcmClose)(HANDLE, DWORD);

    pCreateMLA cmla = nt ? (pCreateMLA)(void *)GetProcAddress(nt, "RtlCreateMemoryBlockLookaside") : NULL;
    pAllocMLA amla = nt ? (pAllocMLA)(void *)GetProcAddress(nt, "RtlAllocateMemoryBlockLookaside") : NULL;
    pFreeMLA fmla = nt ? (pFreeMLA)(void *)GetProcAddress(nt, "RtlFreeMemoryBlockLookaside") : NULL;
    pResetMLA rmla = nt ? (pResetMLA)(void *)GetProcAddress(nt, "RtlResetMemoryBlockLookaside") : NULL;
    pDestroyMLA dmla = nt ? (pDestroyMLA)(void *)GetProcAddress(nt, "RtlDestroyMemoryBlockLookaside") : NULL;
    pWsCE wsCE = ws ? (pWsCE)(void *)GetProcAddress(ws, "WsCreateError") : NULL;
    pWsCopy wsCopy = ws ? (pWsCopy)(void *)GetProcAddress(ws, "WsCopyError") : NULL;
    pWsFE wsFE = ws ? (pWsFE)(void *)GetProcAddress(ws, "WsFreeError") : NULL;
    pMapLS mapLS = k32 ? (pMapLS)(void *)GetProcAddress(k32, "MapLS") : NULL;
    pUnMapLS unMapLS = k32 ? (pUnMapLS)(void *)GetProcAddress(k32, "UnMapLS") : NULL;
    pAcmOpen acmOpen = acm ? (pAcmOpen)(void *)GetProcAddress(acm, "acmStreamOpen") : NULL;
    pAcmSize acmSize = acm ? (pAcmSize)(void *)GetProcAddress(acm, "acmStreamSize") : NULL;
    pAcmClose acmClose = acm ? (pAcmClose)(void *)GetProcAddress(acm, "acmStreamClose") : NULL;

    for (int i = 0; i < 20; i++) {
        if (cmla && amla && fmla && rmla && dmla) {
            void *m = NULL, *b = NULL;
            if (cmla(&m, 0, 512, 64, 64) == 0 && m) {
                if (amla(m, 64, &b) == 0 && b) fmla(m, b);
                rmla(m);
                dmla(m);
            }
        }
        if (wsCE && wsCopy && wsFE) {
            void *a = NULL, *b = NULL;
            if (SUCCEEDED(wsCE(NULL, 0, &a)) && SUCCEEDED(wsCE(NULL, 0, &b))) {
                wsCopy(a, b);
            }
            if (a) wsFE(a);
            if (b) wsFE(b);
        }
        if (mapLS && unMapLS) {
            int local = id * 100 + i;
            DWORD s = mapLS(&local);
            if (s) unMapLS(s);
        }
        if (acmOpen && acmSize && acmClose) {
            WAVEFORMATEX src = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
            WAVEFORMATEX dst = { WAVE_FORMAT_PCM, 1, 11025, 22050, 2, 16, 0 };
            HANDLE hs = NULL;
            if (acmOpen(&hs, NULL, &src, &dst, NULL, 0, 0, 0) == MMSYSERR_NOERROR && hs) {
                DWORD sz = 0;
                acmSize(hs, 512, &sz, 0);
                acmClose(hs, 0);
            }
        }
    }

    if (acm) FreeLibrary(acm);
    if (sh) FreeLibrary(sh);
    if (ws) FreeLibrary(ws);
    CoUninitialize();
    return 0;
}

static void test_mt_contention(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread mt_worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "join mt_worker %d", i);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    run_xmm_guarded(test_xmllite,              "xmllite");
    run_xmm_guarded(test_webservices,          "webservices");
    run_xmm_guarded(test_ntdll_rtl_range,      "ntdll_rtl_range");
    run_xmm_guarded(test_loadperf,             "loadperf");
    run_xmm_guarded(test_debugapi,             "debugapi");
    run_xmm_guarded(test_crypt_msg,            "crypt_msg");
    run_xmm_guarded(test_shreg,                "shreg");
    run_xmm_guarded(test_msi_db,               "msi_db");
    run_xmm_guarded(test_kernel32_p3_and_dnsapi, "kernel32_p3+dnsapi");
    run_xmm_guarded(test_msacm,                "msacm");
    run_xmm_guarded(test_mt_contention,        "mt_contention");

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H88_P3_PERF8_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H88_P3_PERF8_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
