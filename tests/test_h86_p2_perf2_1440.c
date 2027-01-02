/*
 * Focused dual-arch regression test for Bug Hunt 86 Domain 3 Perf Wave 2:
 *   - H86-PRF-04: msxml.cpp always_inline ~NodeDocLock/~DocMultiLock/~MiscLock & MsxCollDispExTearOff::InvokeEx
 *   - H86-PRF-09: ntdll.cpp always_inline ProcFdGuard::~ProcFdGuard/reset/open_at
 *   - H86-PRF-08: SysvScoped{,Rd,Wr}Lock sweep across hot net/file/audio/graphics/input/core/COM TUs
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation across WINAPI/COM calls on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <dispex.h>
#include <msxml6.h>
#include <dwrite_3.h>
#include <mmsystem.h>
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
#define XMM_GUARD_BEGIN() { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); }
#else
#define XMM_GUARD_BEGIN() {
#define XMM_GUARD_END(tag) }
#endif

/* ---- 1. msxml (NodeDocLock / DocMultiLock / MiscLock / MsxCollDispExTearOff::InvokeEx) ---- */
static void test_msxml(void)
{
    static const GUID k_clsid_dom60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLDOMDocument2 *doc1 = NULL, *doc2 = NULL;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = CoCreateInstance(&k_clsid_dom60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc1);
    CHECK(SUCCEEDED(hr) && doc1 != NULL, "CoCreateInstance DOMDocument60 #1 hr=0x%lx", (unsigned long)hr);
    hr = CoCreateInstance(&k_clsid_dom60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc2);
    CHECK(SUCCEEDED(hr) && doc2 != NULL, "CoCreateInstance DOMDocument60 #2 hr=0x%lx", (unsigned long)hr);
    XMM_GUARD_END("msxml create");
    if (!doc1 || !doc2) {
        if (doc1) IXMLDOMDocument2_Release(doc1);
        if (doc2) IXMLDOMDocument2_Release(doc2);
        return;
    }

    BSTR x1 = SysAllocString(L"<root><a id='1'/><b id='2'/></root>");
    BSTR x2 = SysAllocString(L"<other><c id='3'/></other>");
    VARIANT_BOOL ok1 = VARIANT_FALSE, ok2 = VARIANT_FALSE;
    XMM_GUARD_BEGIN();
    IXMLDOMDocument2_put_async(doc1, VARIANT_FALSE);
    IXMLDOMDocument2_put_async(doc2, VARIANT_FALSE);
    hr = IXMLDOMDocument2_loadXML(doc1, x1, &ok1);
    CHECK(hr == S_OK && ok1 == VARIANT_TRUE, "loadXML doc1 hr=0x%lx ok=%d", (unsigned long)hr, ok1);
    hr = IXMLDOMDocument2_loadXML(doc2, x2, &ok2);
    CHECK(hr == S_OK && ok2 == VARIANT_TRUE, "loadXML doc2 hr=0x%lx ok=%d", (unsigned long)hr, ok2);
    XMM_GUARD_END("msxml loadXML");
    SysFreeString(x1);
    SysFreeString(x2);

    /* NodeDocLock + MsxCollDispExTearOff::InvokeEx + IEnumVARIANT (MiscLock) */
    IXMLDOMElement *root1 = NULL, *root2 = NULL;
    IXMLDOMNodeList *kids = NULL;
    XMM_GUARD_BEGIN();
    hr = IXMLDOMDocument2_get_documentElement(doc1, &root1);
    CHECK(hr == S_OK && root1 != NULL, "get_documentElement doc1 hr=0x%lx", (unsigned long)hr);
    hr = IXMLDOMDocument2_get_documentElement(doc2, &root2);
    CHECK(hr == S_OK && root2 != NULL, "get_documentElement doc2 hr=0x%lx", (unsigned long)hr);
    if (root1) {
        hr = IXMLDOMElement_get_childNodes(root1, &kids);
        CHECK(hr == S_OK && kids != NULL, "get_childNodes hr=0x%lx", (unsigned long)hr);
    }
    XMM_GUARD_END("msxml NodeDocLock");

    if (kids) {
        LONG len = 0;
        IDispatchEx *dex = NULL;
        IUnknown *enu = NULL;
        XMM_GUARD_BEGIN();
        hr = IXMLDOMNodeList_get_length(kids, &len);
        CHECK(hr == S_OK && len == 2, "childNodes len=%ld hr=0x%lx", (long)len, (unsigned long)hr);
        hr = IXMLDOMNodeList_QueryInterface(kids, &IID_IDispatchEx, (void **)&dex);
        if (SUCCEEDED(hr) && dex) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatchEx_InvokeEx(dex, 0x0000004a /* DISP_LENGTH */, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 2, "DispEx::InvokeEx length hr=0x%lx vt=%d v=%ld",
                  (unsigned long)hr, res.vt, (long)res.lVal);
            VariantClear(&res);
            IDispatchEx_Release(dex);
        }
        hr = IXMLDOMNodeList__newEnum(kids, &enu);
        CHECK(hr == S_OK && enu != NULL, "get__newEnum hr=0x%lx", (unsigned long)hr);
        if (enu) {
            IEnumVARIANT *ev = NULL;
            hr = IUnknown_QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=0x%lx", (unsigned long)hr);
            if (ev) {
                VARIANT item;
                ULONG got = 0;
                VariantInit(&item);
                hr = IEnumVARIANT_Next(ev, 1, &item, &got);
                CHECK(hr == S_OK && got == 1, "IEnumVARIANT::Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                VariantClear(&item);
                IEnumVARIANT_Reset(ev);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(enu);
        }
        XMM_GUARD_END("msxml DispEx+MiscLock");
        IXMLDOMNodeList_Release(kids);
    }

    /* DocMultiLock: append child from doc2 into doc1 */
    if (root1 && root2) {
        IXMLDOMNode *c = NULL, *appended = NULL;
        XMM_GUARD_BEGIN();
        hr = IXMLDOMElement_get_firstChild(root2, &c);
        CHECK(hr == S_OK && c != NULL, "doc2 firstChild hr=0x%lx", (unsigned long)hr);
        if (c) {
            hr = IXMLDOMElement_appendChild(root1, c, &appended);
            CHECK(hr == S_OK && appended != NULL, "cross-doc appendChild (DocMultiLock) hr=0x%lx", (unsigned long)hr);
            if (appended) IXMLDOMNode_Release(appended);
            IXMLDOMNode_Release(c);
        }
        XMM_GUARD_END("msxml DocMultiLock");
    }

    if (root1) IXMLDOMElement_Release(root1);
    if (root2) IXMLDOMElement_Release(root2);
    IXMLDOMDocument2_Release(doc1);
    IXMLDOMDocument2_Release(doc2);
}

/* ---- 2. ntdll ProcFdGuard & ntdll_sysinfo & ntdll_workerfactory ---- */
typedef LONG (WINAPI *pfn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *pfn_GetSystemCpuSetInformation)(PVOID, ULONG, PULONG, HANDLE, ULONG);
typedef BOOL (WINAPI *pfn_GetProcessDefaultCpuSets)(HANDLE, PULONG, ULONG, PULONG);
typedef BOOL (WINAPI *pfn_SetProcessDefaultCpuSets)(HANDLE, const ULONG *, ULONG);
typedef BOOL (WINAPI *pfn_GetThreadSelectedCpuSets)(HANDLE, PULONG, ULONG, PULONG);
typedef BOOL (WINAPI *pfn_SetThreadSelectedCpuSets)(HANDLE, const ULONG *, ULONG);
typedef LONG (WINAPI *pfn_NtCreateWorkerFactory)(PHANDLE, DWORD, PVOID, HANDLE, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T);
typedef LONG (WINAPI *pfn_NtQueryInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *pfn_NtSetInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG);
typedef LONG (WINAPI *pfn_NtShutdownWorkerFactory)(HANDLE, PLONG);
typedef LONG (WINAPI *pfn_NtClose)(HANDLE);

static void test_ntdll_and_sysinfo(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll != NULL && k32 != NULL, "GetModuleHandle ntdll/kernel32");
    if (!ntdll || !k32) return;

    /* ProcFdGuard via SystemProcessInformation (5) */
    pfn_NtQuerySystemInformation pQSI = (pfn_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(pQSI != NULL, "GetProcAddress NtQuerySystemInformation");
    if (pQSI) {
        ULONG sz = 256 * 1024;
        void *buf = malloc(sz);
        ULONG ret = 0;
        LONG st = -1;
        XMM_GUARD_BEGIN();
        st = pQSI(5 /* SystemProcessInformation */, buf, sz, &ret);
        if (st == (LONG)0xC0000004L && ret > sz) {
            sz = ret + 65536;
            buf = realloc(buf, sz);
            st = pQSI(5, buf, sz, &ret);
        }
        XMM_GUARD_END("NtQuerySystemInformation(5) ProcFdGuard");
        CHECK(st == 0 && ret > 0, "NtQuerySystemInformation(5) st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);
        if (st == 0 && buf) {
            DWORD my_pid = GetCurrentProcessId();
            int found = 0;
            const uint8_t *p = (const uint8_t *)buf;
            for (;;) {
                ULONG next_off = *(const ULONG *)p;
                /* UniqueProcessId is at offset 0x50 on x64, 0x44 on i386 */
                uintptr_t pid = *(const uintptr_t *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44));
                if ((DWORD)pid == my_pid) { found = 1; break; }
                if (!next_off || (size_t)((p - (const uint8_t *)buf) + next_off) >= ret) break;
                p += next_off;
            }
            CHECK(found, "NtQuerySystemInformation(5) found self pid=%lu", (unsigned long)my_pid);
        }
        free(buf);
    }

    /* ntdll_sysinfo: CPU sets */
    pfn_GetSystemCpuSetInformation pGetSysCpu = (pfn_GetSystemCpuSetInformation)GetProcAddress(k32, "GetSystemCpuSetInformation");
    pfn_GetProcessDefaultCpuSets pGetProcCpu = (pfn_GetProcessDefaultCpuSets)GetProcAddress(k32, "GetProcessDefaultCpuSets");
    pfn_SetProcessDefaultCpuSets pSetProcCpu = (pfn_SetProcessDefaultCpuSets)GetProcAddress(k32, "SetProcessDefaultCpuSets");
    pfn_GetThreadSelectedCpuSets pGetThrCpu = (pfn_GetThreadSelectedCpuSets)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    pfn_SetThreadSelectedCpuSets pSetThrCpu = (pfn_SetThreadSelectedCpuSets)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    if (pGetSysCpu && pGetProcCpu && pSetProcCpu && pGetThrCpu && pSetThrCpu) {
        ULONG need = 0;
        ULONG ids[64];
        ULONG req = 0;
        BOOL ok_p = FALSE, ok_sp = FALSE, ok_t = FALSE, ok_st = FALSE;
        XMM_GUARD_BEGIN();
        pGetSysCpu(NULL, 0, &need, GetCurrentProcess(), 0);
        ok_p = pGetProcCpu(GetCurrentProcess(), ids, 64, &req);
        ok_sp = pSetProcCpu(GetCurrentProcess(), NULL, 0);
        ok_t = pGetThrCpu(GetCurrentThread(), ids, 64, &req);
        ok_st = pSetThrCpu(GetCurrentThread(), NULL, 0);
        XMM_GUARD_END("ntdll_sysinfo cpusets");
        CHECK(need > 0, "GetSystemCpuSetInformation need=%lu", (unsigned long)need);
        CHECK(ok_p && ok_sp && ok_t && ok_st, "CpuSets ops ok=%d/%d/%d/%d", ok_p, ok_sp, ok_t, ok_st);
    }

    /* ntdll_workerfactory: 0-spill query/set/shutdown + create */
    pfn_NtCreateWorkerFactory pCreateWF = (pfn_NtCreateWorkerFactory)GetProcAddress(ntdll, "NtCreateWorkerFactory");
    pfn_NtQueryInformationWorkerFactory pQueryWF = (pfn_NtQueryInformationWorkerFactory)GetProcAddress(ntdll, "NtQueryInformationWorkerFactory");
    pfn_NtSetInformationWorkerFactory pSetWF = (pfn_NtSetInformationWorkerFactory)GetProcAddress(ntdll, "NtSetInformationWorkerFactory");
    pfn_NtShutdownWorkerFactory pShutWF = (pfn_NtShutdownWorkerFactory)GetProcAddress(ntdll, "NtShutdownWorkerFactory");
    pfn_NtClose pNtClose = (pfn_NtClose)GetProcAddress(ntdll, "NtClose");
    if (pCreateWF && pQueryWF && pSetWF && pShutWF && pNtClose) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE wf = NULL;
        LONG st_c = -1, st_s = -1, st_q = -1, st_sh = -1;
        ULONG max_w = 4, out_max = 0, retl = 0;
        LONG pend = -1;
        XMM_GUARD_BEGIN();
        st_c = pCreateWF(&wf, 0x000F003Fu, NULL, iocp, GetCurrentProcess(), (void *)(uintptr_t)0x1000, NULL, 4, 0, 0);
        if (st_c == 0 && wf) {
            st_s = pSetWF(wf, 5 /* ThreadMaximum */, &max_w, sizeof(max_w));
            st_q = pQueryWF(wf, 5 /* ThreadMaximum */, &out_max, sizeof(out_max), &retl);
            st_sh = pShutWF(wf, &pend);
            pNtClose(wf);
        }
        XMM_GUARD_END("ntdll_workerfactory");
        CHECK(st_c == 0 && st_s == 0 && st_q == 0 && out_max == 4 && st_sh == 0,
              "WorkerFactory st=%lx/%lx/%lx/%lx out=%lu",
              (unsigned long)st_c, (unsigned long)st_s, (unsigned long)st_q, (unsigned long)st_sh, (unsigned long)out_max);
        if (iocp) CloseHandle(iocp);
    }
}

/* ---- 3. ws2_32_dns & ws2_32_ws1 ---- */
static void test_ws2_dns_ws1(void)
{
    WSADATA wd;
    int r = WSAStartup(MAKEWORD(2, 2), &wd);
    CHECK(r == 0, "WSAStartup r=%d", r);
    if (r != 0) return;

    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int gr = -1;
    XMM_GUARD_BEGIN();
    gr = getaddrinfo("127.0.0.1", "80", &hints, &ai);
    if (gr == 0 && ai) freeaddrinfo(ai);
    /* 0-spill fast path: invalid async handle */
    int cr = WSACancelAsyncRequest((HANDLE)(uintptr_t)0xdeadbeefu);
    CHECK(cr == SOCKET_ERROR, "WSACancelAsyncRequest invalid cr=%d", cr);
    XMM_GUARD_END("ws2_32_dns");
    CHECK(gr == 0, "getaddrinfo(127.0.0.1) gr=%d", gr);

    /* ws2_32_ws1: WSALookupServiceEnd on invalid handle + WSACleanup */
    XMM_GUARD_BEGIN();
    int er = WSALookupServiceEnd((HANDLE)(uintptr_t)0xdeadbeefu);
    CHECK(er == SOCKET_ERROR, "WSALookupServiceEnd invalid er=%d", er);
    XMM_GUARD_END("ws2_32_ws1");

    WSACleanup();
}

/* ---- 4. file_path, file_lock, dirwatch, process_env ---- */
static void test_files_and_env(void)
{
    WCHAR tdir[MAX_PATH] = {0}, cwd[MAX_PATH] = {0}, fpath[MAX_PATH] = {0};
    DWORD n1 = 0, n2 = 0, dt = 0;

    XMM_GUARD_BEGIN();
    n1 = GetTempPathW(MAX_PATH, tdir);
    n2 = GetCurrentDirectoryW(MAX_PATH, cwd);
    dt = GetDriveTypeW(L"C:\\");
    XMM_GUARD_END("file_path basic");
    CHECK(n1 > 0 && n2 > 0 && dt != DRIVE_UNKNOWN, "file_path n1=%lu n2=%lu dt=%lu",
          (unsigned long)n1, (unsigned long)n2, (unsigned long)dt);

    /* process_env */
    WCHAR env_buf[64] = {0};
    BOOL ok_se = FALSE;
    DWORD env_n = 0;
    XMM_GUARD_BEGIN();
    ok_se = SetEnvironmentVariableW(L"TITANIA_H86_PERF2_VAR", L"ok_val");
    env_n = GetEnvironmentVariableW(L"TITANIA_H86_PERF2_VAR", env_buf, 64);
    SetEnvironmentVariableW(L"TITANIA_H86_PERF2_VAR", NULL);
    XMM_GUARD_END("process_env");
    CHECK(ok_se && env_n == 6 && wcscmp(env_buf, L"ok_val") == 0, "process_env ok=%d n=%lu", ok_se, (unsigned long)env_n);

    /* file_path FindFirstFileW + file_lock LockFileEx/UnlockFileEx */
    if (GetTempFileNameW(tdir, L"h86", 0, fpath)) {
        WIN32_FIND_DATAW fd;
        XMM_GUARD_BEGIN();
        HANDLE fh = FindFirstFileW(fpath, &fd);
        CHECK(fh != INVALID_HANDLE_VALUE, "FindFirstFileW");
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
        XMM_GUARD_END("file_path find");

        HANDLE h1 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "CreateFileW lock test");
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov1 = {0}, ov2 = {0};
            BOOL lk1 = FALSE, lk2 = TRUE, ulk1 = FALSE;
            XMM_GUARD_BEGIN();
            lk1 = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov1);
            lk2 = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov2);
            ulk1 = UnlockFileEx(h1, 0, 64, 0, &ov1);
            XMM_GUARD_END("file_lock");
            CHECK(lk1 && !lk2 && ulk1, "file_lock lk1=%d lk2=%d ulk1=%d", lk1, lk2, ulk1);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(fpath);
    }

    /* dirwatch */
    HANDLE dw = INVALID_HANDLE_VALUE;
    XMM_GUARD_BEGIN();
    dw = FindFirstChangeNotificationW(tdir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    if (dw != INVALID_HANDLE_VALUE) FindCloseChangeNotification(dw);
    XMM_GUARD_END("dirwatch");
    CHECK(dw != INVALID_HANDLE_VALUE, "FindFirstChangeNotificationW");
}

/* ---- 5. dwrite_fontset & dwrite_tables ---- */
static void test_dwrite(void)
{
    IDWriteFactory3 *f3 = NULL;
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    XMM_GUARD_END("DWriteCreateFactory3");
    CHECK(SUCCEEDED(hr) && f3 != NULL, "DWriteCreateFactory3 hr=0x%lx", (unsigned long)hr);
    if (!f3) return;

    IDWriteFontSet *fs = NULL;
    XMM_GUARD_BEGIN();
    hr = IDWriteFactory3_GetSystemFontSet(f3, &fs);
    XMM_GUARD_END("dwrite_fontset GetSystemFontSet");
    CHECK(SUCCEEDED(hr) && fs != NULL, "GetSystemFontSet hr=0x%lx", (unsigned long)hr);
    if (fs) {
        UINT32 cnt = 0;
        IDWriteFontFaceReference *ref = NULL;
        XMM_GUARD_BEGIN();
        cnt = IDWriteFontSet_GetFontCount(fs);
        if (cnt > 0) hr = IDWriteFontSet_GetFontFaceReference(fs, 0, &ref);
        XMM_GUARD_END("dwrite_fontset ops");
        CHECK(cnt > 0 && SUCCEEDED(hr) && ref != NULL, "FontSet cnt=%u hr=0x%lx", cnt, (unsigned long)hr);
        if (ref) {
            IDWriteFontFace3 *ff = NULL;
            XMM_GUARD_BEGIN();
            hr = IDWriteFontFaceReference_CreateFontFace(ref, &ff);
            if (SUCCEEDED(hr) && ff) {
                (void)IDWriteFontFace3_IsMonospacedFont(ff);
                (void)IDWriteFontFace3_HasKerningPairs(ff);
                IDWriteFontFace3_Release(ff);
            }
            XMM_GUARD_END("dwrite_tables ops");
            CHECK(SUCCEEDED(hr) && ff != NULL, "CreateFontFace hr=0x%lx", (unsigned long)hr);
            IDWriteFontFaceReference_Release(ref);
        }
        IDWriteFontSet_Release(fs);
    }

    IDWriteFontDownloadQueue *dq = NULL;
    XMM_GUARD_BEGIN();
    hr = IDWriteFactory3_GetFontDownloadQueue(f3, &dq);
    if (SUCCEEDED(hr) && dq) {
        /* 0-spill fast path */
        (void)IDWriteFontDownloadQueue_RemoveListener(dq, 999999u);
        IDWriteFontDownloadQueue_Release(dq);
    }
    XMM_GUARD_END("dwrite_fontset download queue");
    CHECK(SUCCEEDED(hr) && dq != NULL, "GetFontDownloadQueue hr=0x%lx", (unsigned long)hr);
    IDWriteFactory3_Release(f3);
}

/* ---- 6. user32_window, user32_misc, display, user32_display, user32_rawinput ---- */
static BOOL CALLBACK enum_wnd_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd;
    (*(int *)lp)++;
    return TRUE;
}
static BOOL CALLBACK enum_mon_cb(HMONITOR hm, HDC hdc, LPRECT rc, LPARAM lp)
{
    (void)hm; (void)hdc; (void)rc;
    (*(int *)lp)++;
    return TRUE;
}

static void test_user32_and_display(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H86Perf2TestWnd";
    RegisterClassW(&wc);

    HWND hw = NULL, w_owner = NULL, w_popup = NULL;
    HDESK desk = NULL;
    int wcount = 0, mcount = 0;
    UINT raw_n = 0;
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);

    XMM_GUARD_BEGIN();
    hw = CreateWindowExW(0, L"H86Perf2TestWnd", L"Perf2", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (hw) {
        w_owner = GetWindow(hw, GW_OWNER);
        w_popup = GetLastActivePopup(hw);
        EnumThreadWindows(GetCurrentThreadId(), enum_wnd_cb, (LPARAM)&wcount);
        ChangeWindowMessageFilterEx(hw, WM_USER + 1, MSGFLT_ALLOW, NULL);
    }
    desk = GetThreadDesktop(GetCurrentThreadId());
    EnumDisplayDevicesW(NULL, 0, &dd, 0);
    EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm);
    EnumDisplayMonitors(NULL, NULL, enum_mon_cb, (LPARAM)&mcount);
    GetRegisteredRawInputDevices(NULL, &raw_n, sizeof(RAWINPUTDEVICE));
    if (hw) DestroyWindow(hw);
    XMM_GUARD_END("user32+display+rawinput");

    (void)w_owner;
    CHECK(hw != NULL && w_popup == hw && wcount >= 1, "user32_window hw=%p popup=%p cnt=%d", (void *)hw, (void *)w_popup, wcount);
    CHECK(desk != NULL, "GetThreadDesktop");
    CHECK(dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0 && mcount >= 1, "display %lux%lu mons=%d",
          (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight, mcount);
}

/* ---- 7. ole32_ole & ole32_storage ---- */
static void test_ole32(void)
{
    IOleAdviseHolder *oah = NULL;
    IDataAdviseHolder *dah = NULL;
    HRESULT hr1, hr2;

    XMM_GUARD_BEGIN();
    hr1 = CreateOleAdviseHolder(&oah);
    hr2 = CreateDataAdviseHolder(&dah);
    XMM_GUARD_END("ole32_ole create holders");
    CHECK(SUCCEEDED(hr1) && oah != NULL && SUCCEEDED(hr2) && dah != NULL, "AdviseHolders hr=%lx/%lx",
          (unsigned long)hr1, (unsigned long)hr2);

    if (oah) {
        IEnumSTATDATA *es = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = IOleAdviseHolder_EnumAdvise(oah, &es);
        CHECK(hr == E_NOTIMPL && es == NULL, "OAH::EnumAdvise hr=0x%lx", (unsigned long)hr);
        hr = IOleAdviseHolder_Unadvise(oah, 99999u);
        CHECK(hr == OLE_E_NOCONNECTION, "OAH::Unadvise invalid hr=0x%lx", (unsigned long)hr);
        XMM_GUARD_END("ole32_ole OAH");
        IOleAdviseHolder_Release(oah);
    }
    if (dah) {
        IEnumSTATDATA *es = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = IDataAdviseHolder_EnumAdvise(dah, &es);
        CHECK(SUCCEEDED(hr) && es != NULL, "DAH::EnumAdvise hr=0x%lx", (unsigned long)hr);
        if (es) {
            CHECK(IEnumSTATDATA_Reset(es) == S_OK, "StatEnum::Reset");
            CHECK(IEnumSTATDATA_Skip(es, 0) == S_OK, "StatEnum::Skip(0)");
            IEnumSTATDATA *cl = NULL;
            hr = IEnumSTATDATA_Clone(es, &cl);
            CHECK(SUCCEEDED(hr) && cl != NULL, "StatEnum::Clone hr=0x%lx", (unsigned long)hr);
            if (cl) IEnumSTATDATA_Release(cl);
            IEnumSTATDATA_Release(es);
        }
        XMM_GUARD_END("ole32_ole DAH+StatEnum");
        IDataAdviseHolder_Release(dah);
    }

    /* ole32_storage */
    IStorage *stg = NULL;
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (stg) {
        IStorage *sub = NULL;
        IStream *stm = NULL;
        hr = IStorage_CreateStorage(stg, L"Sub1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub);
        CHECK(SUCCEEDED(hr) && sub != NULL, "IStorage::CreateStorage hr=0x%lx", (unsigned long)hr);
        hr = IStorage_CreateStream(stg, L"Stm1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "IStorage::CreateStream hr=0x%lx", (unsigned long)hr);
        if (stm) IStream_Release(stm);
        if (sub) IStorage_Release(sub);
        IStorage_Release(stg);
    }
    XMM_GUARD_END("ole32_storage");
}

/* ---- 8. kernel32_vm & kernel32_heap ---- */
static void test_vm_and_heap(void)
{
    void *p = NULL, *v = NULL;
    HANDLE fm = NULL;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T q = 0;

    XMM_GUARD_BEGIN();
    p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p) {
        *(uint32_t *)p = 0x12345678u;
        q = VirtualQuery(p, &mbi, sizeof(mbi));
        VirtualFree(p, 0, MEM_RELEASE);
    }
    fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    v = fm ? MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    if (v) {
        *(uint32_t *)v = 0xabcdef01u;
        UnmapViewOfFile(v);
    }
    if (fm) CloseHandle(fm);
    XMM_GUARD_END("kernel32_vm");
    CHECK(p != NULL && q == sizeof(mbi) && mbi.State == MEM_COMMIT, "kernel32_vm q=%lu", (unsigned long)q);
    CHECK(fm != NULL && v != NULL, "kernel32_vm mapping");

    HANDLE hp = NULL;
    void *b1 = NULL, *b2 = NULL;
    SIZE_T bsz = 0;
    XMM_GUARD_BEGIN();
    hp = HeapCreate(0, 65536, 0);
    if (hp) {
        b1 = HeapAlloc(hp, HEAP_ZERO_MEMORY, 1024);
        if (b1) b2 = HeapReAlloc(hp, HEAP_ZERO_MEMORY, b1, 8192);
        if (b2) {
            bsz = HeapSize(hp, 0, b2);
            HeapFree(hp, 0, b2);
        }
        HeapDestroy(hp);
    }
    XMM_GUARD_END("kernel32_heap");
    CHECK(hp != NULL && b2 != NULL && bsz == 8192, "kernel32_heap bsz=%lu", (unsigned long)bsz);
}

/* ---- 9. winmm_timer ---- */
static volatile LONG g_timer_fired = 0;
static HANDLE g_timer_ev = NULL;
static void CALLBACK timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    InterlockedIncrement(&g_timer_fired);
    if (g_timer_ev) SetEvent(g_timer_ev);
}

static void test_winmm_timer(void)
{
    g_timer_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    MMRESULT br = TIMERR_NOCANDO, er = TIMERR_NOCANDO;
    UINT tid = 0;
    XMM_GUARD_BEGIN();
    br = timeBeginPeriod(1);
    tid = timeSetEvent(5, 1, timer_cb, 0, TIME_ONESHOT);
    XMM_GUARD_END("winmm_timer set");
    CHECK(br == TIMERR_NOERROR && tid != 0, "winmm_timer br=%u tid=%u", br, tid);
    if (tid && g_timer_ev) {
        DWORD w = WaitForSingleObject(g_timer_ev, 3000);
        CHECK(w == WAIT_OBJECT_0 && g_timer_fired == 1, "winmm_timer wait=%lu fired=%ld",
              (unsigned long)w, (long)g_timer_fired);
    }
    XMM_GUARD_BEGIN();
    if (tid) timeKillEvent(tid);
    er = timeEndPeriod(1);
    XMM_GUARD_END("winmm_timer end");
    CHECK(er == TIMERR_NOERROR, "timeEndPeriod er=%u", er);
    if (g_timer_ev) CloseHandle(g_timer_ev);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_msxml();
    test_ntdll_and_sysinfo();
    test_ws2_dns_ws1();
    test_files_and_env();
    test_dwrite();
    test_user32_and_display();
    test_ole32();
    test_vm_and_heap();
    test_winmm_timer();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H86_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H86_P2_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
