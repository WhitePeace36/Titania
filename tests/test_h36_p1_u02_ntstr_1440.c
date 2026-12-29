/*
 * Bug Hunt 36 P1/P3 regression test:
 *   - kernelbase_internal_ext.cpp (probe_unicode_str: TOCTOU peek + OOM-safe resize + validation)
 *   - samlib.cpp                  (probe_oem_str: TOCTOU peek + OOM-safe resize + MaximumLength check)
 *   - ntdll_rtl_str_ext.cpp       (probe_ustr_read & RtlNtPathNameToDosPathName: full snapshot peek)
 *   - imagehlp.cpp                (copy_guest_cstr: tt_peek_guest_astr unbounded + TOCTOU-safe)
 *   - qmgr.cpp                    (probe_u16: tt_peek_guest_wstr unbounded + TOCTOU-safe;
 *                                  bits_write_job_file_locked -> tt_write_file_atomic)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <bits.h>
#include <bits1_5.h>
#include <bitsmsg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER    ((LONG)0xC000000DL)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((LONG)0xC0000034L)
#endif
#ifndef STATUS_NO_SUCH_USER
#define STATUS_NO_SUCH_USER         ((LONG)0xC0000064L)
#endif
#ifndef BG_E_PASSWORD_TOO_LARGE
#define BG_E_PASSWORD_TOO_LARGE     ((HRESULT)0x8020003EL)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} OEMSTR;

typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUF;

typedef struct {
    USTR String;
    RTL_BUF ByteBuffer;
    WCHAR MinimumStaticBufferForTerminalNul;
} RTL_USTR_BUF;

typedef struct {
    USHORT Checksum;
    BOOLEAN CheckSumInserted;
    UCHAR NameLength;
    WCHAR NameBuffer[8];
    ULONG ExtensionLength;
    WCHAR ExtensionBuffer[4];
    ULONG LastIndexValue;
} GEN83_CTX;

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI page_flipper(void *p)
{
    FlipArg *a = (FlipArg *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void *alloc_guarded_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* 1. kernelbase_internal_ext.cpp: probe_unicode_str */
static void test_kernelbase_probe_ustr(BYTE *pair)
{
    HMODULE hkb = LoadLibraryA("kernelbase.dll");
    CHECK(hkb != NULL, "LoadLibrary(kernelbase) failed");
    if (!hkb) return;

    typedef LONG (WINAPI *fn_clear_t)(const USTR *);
    typedef LONG (WINAPI *fn_notif_t)(HANDLE *, const USTR *);
    fn_clear_t pClear = (fn_clear_t)GetProcAddress(hkb, "PcwClearCounterSetSecurity");
    fn_notif_t pNotif = (fn_notif_t)GetProcAddress(hkb, "PcwCreateNotifier");
    CHECK(pClear != NULL && pNotif != NULL, "Pcw exports missing");
    if (!pClear || !pNotif) return;

    WCHAR ok_buf[] = L"H36_NonExistent_CounterSet";
    USTR ok_u = { (USHORT)(wcslen(ok_buf) * 2), (USHORT)(sizeof(ok_buf)), ok_buf };
    LONG st = pClear(&ok_u);
    CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND, "PcwClear(valid) = 0x%08lx", (unsigned long)st);

    /* Unmapped UNICODE_STRING struct pointer */
    st = pClear((const USTR *)(pair + 4096));
    CHECK(st == STATUS_ACCESS_VIOLATION, "PcwClear(noaccess struct) = 0x%08lx", (unsigned long)st);

    /* Odd length */
    USTR bad_odd = { 3, 6, ok_buf };
    st = pClear(&bad_odd);
    CHECK(st == STATUS_INVALID_PARAMETER, "PcwClear(odd len) = 0x%08lx", (unsigned long)st);

    /* Length > MaximumLength */
    USTR bad_max = { 8, 4, ok_buf };
    st = pClear(&bad_max);
    CHECK(st == STATUS_INVALID_PARAMETER, "PcwClear(len>max) = 0x%08lx", (unsigned long)st);

    /* Non-zero length, NULL buffer */
    USTR bad_null = { 4, 4, NULL };
    st = pClear(&bad_null);
    CHECK(st == STATUS_INVALID_PARAMETER, "PcwClear(null buf) = 0x%08lx", (unsigned long)st);

    /* Buffer straddling PAGE_READWRITE -> PAGE_NOACCESS */
    WCHAR *straddle = (WCHAR *)(pair + 4096 - 4);
    straddle[0] = L'A';
    straddle[1] = L'B';
    USTR bad_straddle = { 8, 8, straddle };
    st = pClear(&bad_straddle);
    CHECK(st == STATUS_ACCESS_VIOLATION, "PcwClear(straddle) = 0x%08lx", (unsigned long)st);

    /* Valid notifier creation */
    HANDLE hnot = NULL;
    st = pNotif(&hnot, &ok_u);
    CHECK(st == STATUS_SUCCESS && hnot != NULL, "PcwCreateNotifier(valid) = 0x%08lx", (unsigned long)st);
    if (hnot) CloseHandle(hnot);

    /* TOCTOU race: flip buffer page between PAGE_READONLY and PAGE_NOACCESS */
    WCHAR *race_buf = (WCHAR *)pair;
    for (int i = 0; i < 128; i++) race_buf[i] = L'X';
    race_buf[128] = 0;
    USTR race_u = { 256, 258, race_buf };
    FlipArg fa = { pair, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    for (int i = 0; i < 400; i++) {
        LONG r = pClear(&race_u);
        CHECK(r == STATUS_OBJECT_NAME_NOT_FOUND || r == STATUS_ACCESS_VIOLATION,
              "PcwClear TOCTOU unexpected 0x%08lx", (unsigned long)r);
    }
    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
}

/* 2. samlib.cpp: probe_oem_str */
static void test_samlib_probe_oem(BYTE *pair)
{
    HMODULE hsam = LoadLibraryA("samlib.dll");
    CHECK(hsam != NULL, "LoadLibrary(samlib) failed");
    if (!hsam) return;

    typedef LONG (WINAPI *fn_oem_t)(OEMSTR *, OEMSTR *, void *, void *);
    fn_oem_t pOemChg = (fn_oem_t)GetProcAddress(hsam, "SamiOemChangePasswordUser2");
    CHECK(pOemChg != NULL, "SamiOemChangePasswordUser2 missing");
    if (!pOemChg) return;

    BYTE pw1[16] = { 1 }, pw2[16] = { 2 };
    char uname[] = "NoSuchUser_H36_1440";
    OEMSTR u = { (USHORT)strlen(uname), (USHORT)(sizeof(uname)), uname };
    LONG st = pOemChg(NULL, &u, pw1, pw2);
    CHECK(st == STATUS_NO_SUCH_USER, "SamiOemChangePasswordUser2(valid) = 0x%08lx", (unsigned long)st);

    /* Unmapped OEMSTR struct */
    st = pOemChg(NULL, (OEMSTR *)(pair + 4096), pw1, pw2);
    CHECK(st == STATUS_INVALID_PARAMETER, "SamiOemChangePasswordUser2(noaccess struct) = 0x%08lx", (unsigned long)st);

    /* Length > MaximumLength (with MaximumLength != 0) */
    OEMSTR bad_max = { 10, 4, uname };
    st = pOemChg(NULL, &bad_max, pw1, pw2);
    CHECK(st == STATUS_INVALID_PARAMETER, "SamiOemChangePasswordUser2(len>max) = 0x%08lx", (unsigned long)st);

    /* Buffer straddling guard page */
    char *straddle = (char *)(pair + 4096 - 4);
    memcpy(straddle, "abcd", 4);
    OEMSTR bad_buf = { 8, 8, straddle };
    st = pOemChg(NULL, &bad_buf, pw1, pw2);
    CHECK(st == STATUS_INVALID_PARAMETER, "SamiOemChangePasswordUser2(straddle) = 0x%08lx", (unsigned long)st);

    /* TOCTOU race on both struct and buffer */
    char *race_buf = (char *)pair;
    memset(race_buf, 'Z', 128);
    race_buf[128] = 0;
    OEMSTR race_u = { 128, 129, race_buf };
    FlipArg fa = { pair, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fa, 0, NULL);
    for (int i = 0; i < 400; i++) {
        LONG r = pOemChg(NULL, &race_u, pw1, pw2);
        CHECK(r == STATUS_NO_SUCH_USER || r == STATUS_INVALID_PARAMETER,
              "SamiOemChangePasswordUser2 TOCTOU unexpected 0x%08lx", (unsigned long)r);
    }
    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
}

/* 3. ntdll_rtl_str_ext.cpp: probe_ustr_read & RtlNtPathNameToDosPathName */
static void test_ntdll_rtl_str_ext(BYTE *pair)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll) failed");
    if (!hnt) return;

    typedef LONG (WINAPI *fn_trail_t)(ULONG, const USTR *, ULONG *);
    typedef LONG (WINAPI *fn_last_t)(ULONG, const USTR *, ULONG *);
    typedef LONG (WINAPI *fn_ui_t)(const USTR *, USTR *, BOOLEAN);
    typedef LONG (WINAPI *fn_dns_t)(USTR *, const USTR *, BOOLEAN);
    typedef LONG (WINAPI *fn_83_t)(const USTR *, BOOLEAN, GEN83_CTX *, USTR *);
    typedef LONG (WINAPI *fn_app_t)(ULONG, RTL_USTR_BUF *, const USTR *);
    typedef LONG (WINAPI *fn_nt2dos_t)(ULONG, RTL_USTR_BUF *, ULONG *, WCHAR **);
    typedef void (WINAPI *fn_free_t)(USTR *);

    fn_trail_t  pTrail  = (fn_trail_t)GetProcAddress(hnt, "RtlGetLengthWithoutTrailingPathSeperators");
    fn_last_t   pLast   = (fn_last_t)GetProcAddress(hnt, "RtlGetLengthWithoutLastFullDosOrNtPathElement");
    fn_ui_t     pUi     = (fn_ui_t)GetProcAddress(hnt, "RtlConvertUiListToApiList");
    fn_dns_t    pDns    = (fn_dns_t)GetProcAddress(hnt, "RtlDnsHostNameToComputerName");
    fn_83_t     p83     = (fn_83_t)GetProcAddress(hnt, "RtlGenerate8dot3Name");
    fn_app_t    pApp    = (fn_app_t)GetProcAddress(hnt, "RtlAppendPathElement");
    fn_nt2dos_t pNt2Dos = (fn_nt2dos_t)GetProcAddress(hnt, "RtlNtPathNameToDosPathName");
    fn_free_t   pFree   = (fn_free_t)GetProcAddress(hnt, "RtlFreeUnicodeString");
    CHECK(pTrail && pLast && pUi && pDns && p83 && pApp && pNt2Dos && pFree, "ntdll rtl str ext exports missing");
    if (!pTrail || !pLast || !pUi || !pDns || !p83 || !pApp || !pNt2Dos || !pFree) return;

    /* Functional parity checks */
    WCHAR p1[] = L"C:\\Windows\\\\\\";
    USTR u1 = { (USHORT)(wcslen(p1) * 2), (USHORT)sizeof(p1), p1 };
    ULONG out_len = 99;
    CHECK(pTrail(0, &u1, &out_len) == STATUS_SUCCESS && out_len == 10, "pTrail got %lu", (unsigned long)out_len);

    WCHAR p2[] = L"C:\\Dir\\Sub\\File.txt";
    USTR u2 = { (USHORT)(wcslen(p2) * 2), (USHORT)sizeof(p2), p2 };
    CHECK(pLast(0, &u2, &out_len) == STATUS_SUCCESS && out_len == 11, "pLast got %lu", (unsigned long)out_len);

    WCHAR ui_s[] = L"one, two; three";
    USTR u_ui = { (USHORT)(wcslen(ui_s) * 2), (USHORT)sizeof(ui_s), ui_s };
    USTR api_out = { 0, 0, NULL };
    CHECK(pUi(&u_ui, &api_out, FALSE) == STATUS_SUCCESS && api_out.Buffer != NULL && api_out.Length > 0, "pUi failed");
    if (api_out.Buffer) pFree(&api_out);

    WCHAR dns_s[] = L"myhost.example.com";
    USTR u_dns = { (USHORT)(wcslen(dns_s) * 2), (USHORT)sizeof(dns_s), dns_s };
    WCHAR comp_buf[32] = { 0 };
    USTR comp = { 0, sizeof(comp_buf), comp_buf };
    CHECK(pDns(&comp, &u_dns, FALSE) == STATUS_SUCCESS && wcscmp(comp_buf, L"MYHOST") == 0, "pDns failed");

    WCHAR long_s[] = L"LongFileName.txt";
    USTR u_long = { (USHORT)(wcslen(long_s) * 2), (USHORT)sizeof(long_s), long_s };
    GEN83_CTX ctx;
    memset(&ctx, 0, sizeof(ctx));
    WCHAR short_buf[32] = { 0 };
    USTR short_u = { 0, sizeof(short_buf), short_buf };
    CHECK(p83(&u_long, FALSE, &ctx, &short_u) == STATUS_SUCCESS && short_u.Length > 0, "p83 failed");

    /* RtlAppendPathElement & RtlNtPathNameToDosPathName */
    WCHAR static_buf[128] = L"\\??\\C:\\Foo";
    RTL_USTR_BUF rbuf;
    memset(&rbuf, 0, sizeof(rbuf));
    rbuf.String.Buffer = static_buf;
    rbuf.String.Length = (USHORT)(wcslen(static_buf) * 2);
    rbuf.String.MaximumLength = sizeof(static_buf);
    rbuf.ByteBuffer.Buffer = (BYTE *)static_buf;
    rbuf.ByteBuffer.StaticBuffer = (BYTE *)static_buf;
    rbuf.ByteBuffer.Size = sizeof(static_buf);
    rbuf.ByteBuffer.StaticSize = sizeof(static_buf);

    WCHAR elem_s[] = L"Bar.txt";
    USTR u_elem = { (USHORT)(wcslen(elem_s) * 2), (USHORT)sizeof(elem_s), elem_s };
    CHECK(pApp(0, &rbuf, &u_elem) == STATUS_SUCCESS, "pApp failed");

    ULONG disp = 0;
    WCHAR *fp = NULL;
    CHECK(pNt2Dos(0, &rbuf, &disp, &fp) == STATUS_SUCCESS && disp == 3 &&
          wcscmp(rbuf.String.Buffer, L"C:\\Foo\\Bar.txt") == 0, "pNt2Dos failed (disp=%lu)", (unsigned long)disp);

    /* Guard-page fault checks */
    WCHAR *straddle = (WCHAR *)(pair + 4096 - 4);
    straddle[0] = L'C'; straddle[1] = L':';
    USTR u_bad = { 12, 12, straddle };
    CHECK(pTrail(0, &u_bad, &out_len) == STATUS_ACCESS_VIOLATION, "pTrail straddle");
    CHECK(pTrail(0, (const USTR *)(pair + 4096), &out_len) == STATUS_ACCESS_VIOLATION, "pTrail noaccess struct");
    CHECK(pDns(&comp, &u_bad, FALSE) == STATUS_ACCESS_VIOLATION, "pDns straddle");

    /* TOCTOU stress against RtlGetLengthWithoutTrailingPathSeperators, RtlDnsHostNameToComputerName,
     * RtlConvertUiListToApiList, and RtlNtPathNameToDosPathName */
    WCHAR *race_buf = (WCHAR *)pair;
    const WCHAR *sample = L"\\??\\C:\\Alpha\\Beta\\Gamma\\Delta\\\\";
    size_t slen = wcslen(sample);
    memcpy(race_buf, sample, (slen + 1) * sizeof(WCHAR));
    USTR race_u = { (USHORT)(slen * 2), (USHORT)((slen + 1) * 2), race_buf };

    FlipArg fa = { pair, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fa, 0, NULL);
    for (int i = 0; i < 400; i++) {
        LONG r1 = pTrail(0, &race_u, &out_len);
        CHECK(r1 == STATUS_SUCCESS || r1 == STATUS_ACCESS_VIOLATION, "pTrail TOCTOU 0x%08lx", (unsigned long)r1);
        LONG r2 = pDns(&comp, &race_u, FALSE);
        CHECK(r2 == STATUS_SUCCESS || r2 == STATUS_ACCESS_VIOLATION || r2 == (LONG)0xC0000122L,
              "pDns TOCTOU 0x%08lx", (unsigned long)r2);
        USTR a2 = { 0, 0, NULL };
        LONG r3 = pUi(&race_u, &a2, FALSE);
        CHECK(r3 == STATUS_SUCCESS || r3 == STATUS_ACCESS_VIOLATION, "pUi TOCTOU 0x%08lx", (unsigned long)r3);
        if (a2.Buffer) pFree(&a2);

        WCHAR dst_static[128] = { 0 };
        RTL_USTR_BUF r2b;
        memset(&r2b, 0, sizeof(r2b));
        r2b.String = race_u;
        r2b.ByteBuffer.Buffer = (BYTE *)dst_static;
        r2b.ByteBuffer.StaticBuffer = (BYTE *)dst_static;
        r2b.ByteBuffer.Size = sizeof(dst_static);
        r2b.ByteBuffer.StaticSize = sizeof(dst_static);
        LONG r4 = pNt2Dos(0, &r2b, &disp, &fp);
        CHECK(r4 == STATUS_SUCCESS || r4 == STATUS_ACCESS_VIOLATION, "pNt2Dos TOCTOU 0x%08lx", (unsigned long)r4);
    }
    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
}

/* 4. imagehlp.cpp: copy_guest_cstr (unbounded + TOCTOU-safe) */
static void test_imagehlp_copy_guest_cstr(BYTE *pair)
{
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    CHECK(himg != NULL, "LoadLibrary(imagehlp) failed");
    if (!himg) return;

    typedef void *(WINAPI *fn_imgload_t)(const char *, const char *);
    fn_imgload_t pImageLoad = (fn_imgload_t)GetProcAddress(himg, "ImageLoad");
    CHECK(pImageLoad != NULL, "ImageLoad missing");
    if (!pImageLoad) return;

    /* NULL and unmapped pointer -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(pImageLoad(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "ImageLoad(NULL) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(pImageLoad((const char *)(pair + 4096), NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "ImageLoad(noaccess) gle=%lu", (unsigned long)GetLastError());

    /* Unterminated string hitting guard page -> ERROR_INVALID_PARAMETER */
    char *unterm = (char *)(pair + 4096 - 16);
    memset(unterm, 'A', 16);
    SetLastError(0);
    CHECK(pImageLoad(unterm, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "ImageLoad(unterm guard) gle=%lu", (unsigned long)GetLastError());

    /* Uncapped > 32768-byte valid string: must NOT fail with ERROR_INVALID_PARAMETER (old MAX_GUEST_STR cap) */
    size_t big_n = 40000;
    char *big = (char *)malloc(big_n + 1);
    CHECK(big != NULL, "malloc(40001) failed");
    if (big) {
        memset(big, 'a', big_n);
        big[big_n] = '\0';
        SetLastError(0);
        void *res = pImageLoad(big, NULL);
        DWORD gle = GetLastError();
        CHECK(res == NULL && gle == ERROR_FILE_NOT_FOUND,
              "ImageLoad(40000-byte path) res=%p gle=%lu (want ERROR_FILE_NOT_FOUND=2, not INVALID_PARAMETER=87)",
              res, (unsigned long)gle);
        free(big);
    }

    /* TOCTOU race against ImageLoad */
    char *race_s = (char *)pair;
    strcpy(race_s, "C:\\nonexistent_h36_imagehlp_1440.dll");
    FlipArg fa = { pair, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fa, 0, NULL);
    for (int i = 0; i < 300; i++) {
        void *r = pImageLoad(race_s, NULL);
        CHECK(r == NULL, "ImageLoad TOCTOU returned non-NULL");
    }
    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
}

/* 5. qmgr.cpp: probe_u16 (unbounded + TOCTOU-safe) + bits_write_job_file_locked (tt_write_file_atomic) */
static void test_qmgr_probe_and_atomic(BYTE *pair)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx = 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IBackgroundCopyManager *mgr = NULL;
    hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                          &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(BITS) = 0x%08lx", (unsigned long)hr);
    if (!mgr) { CoUninitialize(); return; }

    /* CreateJob with unmapped / unterminated DisplayName */
    GUID jid;
    memset(&jid, 0, sizeof(jid));
    IBackgroundCopyJob *job = NULL;
    hr = IBackgroundCopyManager_CreateJob(mgr, (LPCWSTR)(pair + 4096), BG_JOB_TYPE_DOWNLOAD, &jid, &job);
    CHECK(hr == E_INVALIDARG && job == NULL, "CreateJob(noaccess) = 0x%08lx", (unsigned long)hr);

    WCHAR *unterm = (WCHAR *)(pair + 4096 - 8);
    unterm[0] = L'A'; unterm[1] = L'B'; unterm[2] = L'C'; unterm[3] = L'D';
    hr = IBackgroundCopyManager_CreateJob(mgr, unterm, BG_JOB_TYPE_DOWNLOAD, &jid, &job);
    CHECK(hr == E_INVALIDARG && job == NULL, "CreateJob(unterm guard) = 0x%08lx", (unsigned long)hr);

    /* Create real job -> exercises bits_write_job_file_locked -> tt_write_file_atomic */
    hr = IBackgroundCopyManager_CreateJob(mgr, L"H36_Atomic_Job", BG_JOB_TYPE_DOWNLOAD, &jid, &job);
    CHECK(SUCCEEDED(hr) && job != NULL, "CreateJob(valid) = 0x%08lx", (unsigned long)hr);
    if (job) {
        hr = IBackgroundCopyJob_SetDescription(job, L"H36_Desc_Persisted");
        CHECK(SUCCEEDED(hr), "SetDescription = 0x%08lx", (unsigned long)hr);

        /* Verify persistence round-trip via GetJob */
        IBackgroundCopyJob *job_re = NULL;
        hr = IBackgroundCopyManager_GetJob(mgr, &jid, &job_re);
        CHECK(SUCCEEDED(hr) && job_re != NULL, "GetJob = 0x%08lx", (unsigned long)hr);
        if (job_re) {
            LPWSTR dname = NULL, desc = NULL;
            CHECK(SUCCEEDED(IBackgroundCopyJob_GetDisplayName(job_re, &dname)) && dname &&
                  wcscmp(dname, L"H36_Atomic_Job") == 0, "GetDisplayName mismatch");
            CHECK(SUCCEEDED(IBackgroundCopyJob_GetDescription(job_re, &desc)) && desc &&
                  wcscmp(desc, L"H36_Desc_Persisted") == 0, "GetDescription mismatch");
            if (dname) CoTaskMemFree(dname);
            if (desc) CoTaskMemFree(desc);
            IBackgroundCopyJob_Release(job_re);
        }

        /* SetCredentials with > 65538-char password: must return BG_E_PASSWORD_TOO_LARGE (no artificial 65538 cap!) */
        IBackgroundCopyJob2 *job2 = NULL;
        hr = IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob2, (void **)&job2);
        CHECK(SUCCEEDED(hr) && job2 != NULL, "QI(IBackgroundCopyJob2) = 0x%08lx", (unsigned long)hr);
        if (job2) {
            size_t pw_len = 70000;
            WCHAR *big_pw = (WCHAR *)malloc((pw_len + 1) * sizeof(WCHAR));
            CHECK(big_pw != NULL, "malloc(big_pw) failed");
            if (big_pw) {
                for (size_t i = 0; i < pw_len; i++) big_pw[i] = L'P';
                big_pw[pw_len] = 0;
                BG_AUTH_CREDENTIALS cred;
                memset(&cred, 0, sizeof(cred));
                cred.Target = BG_AUTH_TARGET_SERVER;
                cred.Scheme = BG_AUTH_SCHEME_BASIC;
                cred.Credentials.Basic.UserName = (LPWSTR)L"user";
                cred.Credentials.Basic.Password = big_pw;
                hr = IBackgroundCopyJob2_SetCredentials(job2, &cred);
                CHECK(hr == BG_E_PASSWORD_TOO_LARGE,
                      "SetCredentials(70000-char pw) = 0x%08lx (want BG_E_PASSWORD_TOO_LARGE=0x8020003E)",
                      (unsigned long)hr);
                free(big_pw);
            }
            IBackgroundCopyJob2_Release(job2);
        }

        /* TOCTOU race against SetDescription */
        WCHAR *race_w = (WCHAR *)pair;
        wcscpy(race_w, L"H36_TOCTOU_BITS_Description");
        FlipArg fa = { pair, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            HRESULT r = IBackgroundCopyJob_SetDescription(job, race_w);
            CHECK(r == S_OK || r == E_INVALIDARG, "SetDescription TOCTOU 0x%08lx", (unsigned long)r);
        }
        InterlockedExchange(&fa.stop, 1);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }

        CHECK(SUCCEEDED(IBackgroundCopyJob_Cancel(job)), "Cancel job failed");
        IBackgroundCopyJob_Release(job);
    }

    IBackgroundCopyManager_Release(mgr);
    CoUninitialize();
}

int main(void)
{
    BYTE *pair = (BYTE *)alloc_guarded_pair();
    CHECK(pair != NULL, "alloc_guarded_pair failed");
    if (!pair) return 1;

    test_kernelbase_probe_ustr(pair);
    test_samlib_probe_oem(pair);
    test_ntdll_rtl_str_ext(pair);
    test_imagehlp_copy_guest_cstr(pair);
    test_qmgr_probe_and_atomic(pair);

    VirtualFree(pair, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H36_P1_U02_NTSTR_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H36_P1_U02_NTSTR_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
