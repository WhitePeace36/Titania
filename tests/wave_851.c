/* Wave 851 regression test: Windows 10.0.26100 oracle parity for SEH / x64 dispatcher .pdata /
 * VEH RtlVirtualUnwind walk / RtlRaiseStatus / #DE quotient overflow, file TEB.LastStatusValue,
 * invalid filename chars, POSIX delete flags & delete-pending, symlink REPARSE_POINT, NTFS ADS,
 * sparse FSCTL_SET_ZERO_DATA + QUERY_ALLOCATED_RANGES, ReadDirectoryChangesW small-buf overflow,
 * CallNamedPipeW busy timeout, ImpersonateNamedPipeClient before-read, and registry copytree/link. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

typedef LONG (NTAPI *fn_RtlGetLastNtStatus)(void);
typedef void (NTAPI *fn_RtlRaiseStatus)(LONG);
typedef LONG (NTAPI *fn_NtDeleteKey)(HANDLE);

/* ---- 1. x64 Dispatcher .pdata & VEH RtlVirtualUnwind walk ---- */
#ifdef _WIN64
static void inspect_unwind(DWORD64 base, const RUNTIME_FUNCTION *rf, int *mf, int *err, DWORD *alloc)
{
    *mf = 0; *err = 0; *alloc = 0;
    const BYTE *ui = (const BYTE *)(uintptr_t)(base + rf->UnwindData);
    BYTE cnt = ui[2];
    const BYTE *codes = ui + 4;
    for (unsigned i = 0; i < cnt; ) {
        BYTE op = (BYTE)(codes[2 * i + 1] & 0x0Fu);
        BYTE info = (BYTE)((codes[2 * i + 1] >> 4) & 0x0Fu);
        if (op == 10) { *mf = 1; *err = info; i += 1; }
        else if (op == 2) { *alloc += (DWORD)(info + 1) * 8u; i += 1; }
        else if (op == 1) {
            if (info == 0 && i + 1 < cnt) {
                WORD s = 0; memcpy(&s, &codes[2 * (i + 1)], 2);
                *alloc += (DWORD)s * 8u; i += 2;
            } else if (i + 2 < cnt) {
                DWORD s = 0; memcpy(&s, &codes[2 * (i + 1)], 4);
                *alloc += s; i += 3;
            } else break;
        } else if (op == 4 || op == 8) i += 2;
        else if (op == 5 || op == 9) i += 3;
        else i += 1;
    }
}

static volatile int g_av_armed;
static void *g_noacc_page;
static volatile int g_walk_hit_fn, g_walk_hit_rip, g_walk_saw_ntdll;
static volatile int g_walk_hit_caller, g_walk_hit_outer;
static volatile DWORD64 g_expected_rbp, g_walk_fault_rbp;
static DWORD64 g_caller_lo, g_caller_hi, g_outer_lo, g_outer_hi;

static NOINLINE DWORD leaf_fault_reader(const volatile DWORD *p)
{
    DWORD v = *p;
    __asm__ volatile("" :: "r"(v) : "memory");
    return v;
}

static NOINLINE __attribute__((optimize("no-omit-frame-pointer")))
DWORD rbp_caller(const volatile DWORD *p, int dyn_sz)
{
    volatile char *pad = (volatile char *)__builtin_alloca((size_t)dyn_sz);
    pad[0] = 0x5A;
    DWORD64 cur_rbp = 0;
    __asm__ volatile("mov %%rbp, %0" : "=r"(cur_rbp));
    g_expected_rbp = cur_rbp;
    DWORD v = leaf_fault_reader(p);
    return v ^ (DWORD)(pad[0] & 0u);
}

static LONG CALLBACK av_walk_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->NumberParameters < 2 ||
        ep->ExceptionRecord->ExceptionInformation[1] != (ULONG_PTR)g_noacc_page)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    DWORD64 fault_rip = ep->ContextRecord->Rip;
    DWORD64 fn_base = 0;
    RUNTIME_FUNCTION *fn_rf = RtlLookupFunctionEntry(fault_rip, &fn_base, NULL);
    DWORD64 fn_lo = fn_rf ? (fn_base + fn_rf->BeginAddress) : 0;
    DWORD64 fn_hi = fn_rf ? (fn_base + fn_rf->EndAddress) : 0;

    CONTEXT wc;
    memset(&wc, 0, sizeof wc);
    RtlCaptureContext(&wc);
    for (int step = 0; step < 32 && wc.Rip != 0; step++) {
        DWORD64 ib = 0;
        RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry(wc.Rip, &ib, NULL);
        if (hNtdll && ib == (DWORD64)(uintptr_t)hNtdll) g_walk_saw_ntdll = 1;
        if (wc.Rip == fault_rip) { g_walk_hit_rip = 1; g_walk_hit_fn = 1; g_walk_fault_rbp = wc.Rbp; }
        else if (fn_rf && wc.Rip >= fn_lo && wc.Rip < fn_hi) { g_walk_hit_fn = 1; if (!g_walk_fault_rbp) g_walk_fault_rbp = wc.Rbp; }
        if (g_caller_lo && wc.Rip >= g_caller_lo && wc.Rip < g_caller_hi) g_walk_hit_caller = 1;
        if (g_outer_lo && wc.Rip >= g_outer_lo && wc.Rip < g_outer_hi) { g_walk_hit_outer = 1; break; }
        DWORD64 prev = wc.Rsp;
        if (rf) {
            PVOID hd = NULL; DWORD64 est = 0;
            RtlVirtualUnwind(0, ib, wc.Rip, rf, &wc, &hd, &est, NULL);
        } else {
            wc.Rip = *(const DWORD64 *)(uintptr_t)wc.Rsp;
            wc.Rsp += 8;
        }
        if (wc.Rsp < prev) break;
    }
    DWORD oldp = 0;
    VirtualProtect(g_noacc_page, 4096, PAGE_READONLY, &oldp);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static NOINLINE void test_x64_dispatchers_and_walk(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    static const struct { const char *name; int mf, err, acls; } exp[] = {
        { "KiUserExceptionDispatcher",      1, 0, 2 },
        { "KiUserApcDispatcher",            1, 0, 2 },
        { "KiUserCallbackDispatcher",       1, 0, 1 },
        { "KiRaiseUserExceptionDispatcher", 0, 0, 1 },
        { "RtlUserThreadStart",             0, 0, 1 },
    };
    for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++) {
        void *fn = (void *)GetProcAddress(nt, exp[i].name);
        CHECK(fn != NULL);
        if (!fn) continue;
        DWORD64 ib = 0;
        RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)fn, &ib, NULL);
        CHECK(rf != NULL);
        if (!rf) continue;
        int mf = 0, err = 0; DWORD alloc = 0;
        inspect_unwind(ib, rf, &mf, &err, &alloc);
        int acls = alloc == 0 ? 0 : (alloc >= 0x100u ? 2 : 1);
        CHECK(mf == exp[i].mf && err == exp[i].err && acls == exp[i].acls);
    }

    DWORD64 cb = 0, ob = 0;
    RUNTIME_FUNCTION *crf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)rbp_caller, &cb, NULL);
    RUNTIME_FUNCTION *orf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)test_x64_dispatchers_and_walk, &ob, NULL);
    if (crf) { g_caller_lo = cb + crf->BeginAddress; g_caller_hi = cb + crf->EndAddress; }
    if (orf) { g_outer_lo  = ob + orf->BeginAddress; g_outer_hi  = ob + orf->EndAddress; }

    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noacc_page != NULL);
    if (g_noacc_page) {
        PVOID vh = AddVectoredExceptionHandler(1, av_walk_veh);
        g_av_armed = 1;
        volatile int dyn = 64;
        volatile DWORD v = rbp_caller((const volatile DWORD *)g_noacc_page, dyn);
        g_av_armed = 0;
        CHECK(v == 0 && g_walk_hit_fn == 1 && g_walk_hit_rip == 1 && g_walk_saw_ntdll == 1);
        CHECK(g_expected_rbp != 0 && g_walk_fault_rbp == g_expected_rbp);
        CHECK(g_walk_hit_caller == 1 && g_walk_hit_outer == 1);
        RemoveVectoredExceptionHandler(vh);
        VirtualFree(g_noacc_page, 0, MEM_RELEASE);
    }
}
#endif

/* ---- 2. RtlRaiseStatus flags & #DE INT_MIN / -1 overflow ---- */
static jmp_buf g_seh_jb;
static volatile int g_seh_armed;
static volatile DWORD g_seh_code, g_seh_flags;

static LONG CALLBACK seh_catch_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_seh_armed) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0851001u || c == 0xC0000094u || c == 0xC0000095u) {
        g_seh_armed = 0;
        g_seh_code = c;
        g_seh_flags = ep->ExceptionRecord->ExceptionFlags;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static NOINLINE int do_idiv(int a, int b)
{
    volatile int vb = b;
    return a / vb;
}

static void test_raise_status_and_de(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlRaiseStatus pRaise = (fn_RtlRaiseStatus)GetProcAddress(nt, "RtlRaiseStatus");
    CHECK(pRaise != NULL);
    PVOID vh = AddVectoredExceptionHandler(1, seh_catch_veh);
    CHECK(vh != NULL);

    if (pRaise) {
        g_seh_code = 0; g_seh_flags = 0; g_seh_armed = 1;
        if (setjmp(g_seh_jb) == 0) pRaise((LONG)0xE0851001u);
        g_seh_armed = 0;
#ifdef _WIN64
        CHECK(g_seh_code == 0xE0851001u && g_seh_flags == 0x81u);
#else
        CHECK(g_seh_code == 0xE0851001u && g_seh_flags == 0x01u);
#endif
    }

    /* INT_MIN / -1 -> STATUS_INTEGER_OVERFLOW (0xC0000095) */
    g_seh_code = 0; g_seh_armed = 1;
    if (setjmp(g_seh_jb) == 0) { volatile int r = do_idiv((int)0x80000000u, -1); (void)r; }
    g_seh_armed = 0;
    CHECK(g_seh_code == 0xC0000095u);

    /* 1 / 0 -> STATUS_INTEGER_DIVIDE_BY_ZERO (0xC0000094) */
    g_seh_code = 0; g_seh_armed = 1;
    if (setjmp(g_seh_jb) == 0) { volatile int r = do_idiv(1, 0); (void)r; }
    g_seh_armed = 0;
    CHECK(g_seh_code == 0xC0000094u);

    RemoveVectoredExceptionHandler(vh);
}

/* ---- 3. File LSV, Invalid Chars, POSIX Delete, Symlink, ADS, Sparse, RDC ---- */
typedef struct { LONGLONG StreamSize; WCHAR cStreamName[MAX_PATH + 36]; } W851_STREAM_DATA;
typedef struct { DWORD Flags; } W851_DISP_EX;
typedef struct { LARGE_INTEGER FileOffset; LARGE_INTEGER BeyondFinalZero; } W851_ZERO_DATA;
typedef struct { LARGE_INTEGER FileOffset; LARGE_INTEGER Length; } W851_ALLOC_RANGE;

static void test_filesystem(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_RtlGetLastNtStatus pGetLsv = (fn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    HANDLE (WINAPI *pFindFirstStreamW)(LPCWSTR, DWORD, LPVOID, DWORD) =
        (HANDLE (WINAPI *)(LPCWSTR, DWORD, LPVOID, DWORD))GetProcAddress(k32, "FindFirstStreamW");
    BOOL (WINAPI *pFindNextStreamW)(HANDLE, LPVOID) =
        (BOOL (WINAPI *)(HANDLE, LPVOID))GetProcAddress(k32, "FindNextStreamW");
    BOOL (WINAPI *pSetFileInfo)(HANDLE, DWORD, LPVOID, DWORD) =
        (BOOL (WINAPI *)(HANDLE, DWORD, LPVOID, DWORD))GetProcAddress(k32, "SetFileInformationByHandle");
    BOOLEAN (WINAPI *pCreateSymlinkW)(LPCWSTR, LPCWSTR, DWORD) =
        (BOOLEAN (WINAPI *)(LPCWSTR, LPCWSTR, DWORD))GetProcAddress(k32, "CreateSymbolicLinkW");

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], f1[MAX_PATH + 32], bad[MAX_PATH + 32], miss[MAX_PATH + 32], missd[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(dir, MAX_PATH, L"%ls\\tt_w851_%lu", tmp, (unsigned long)pid);
    CreateDirectoryW(dir, NULL);

    swprintf(f1, MAX_PATH + 32, L"%ls\\base.txt", dir);
    swprintf(bad, MAX_PATH + 32, L"%ls\\bad|?name.txt", dir);
    swprintf(miss, MAX_PATH + 32, L"%ls\\missing.txt", dir);
    swprintf(missd, MAX_PATH + 32, L"%ls\\nodir\\sub.txt", dir);

    HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(h, "MAIN1234", 8, &nw, NULL); CloseHandle(h); }

    /* CreateFileW LastStatusValue + invalid chars */
    CHECK(CreateFileW(bad, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_INVALID_NAME);
    if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC0000033u);

    CHECK(CreateFileW(miss, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC0000034u);

    CHECK(CreateFileW(missd, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_PATH_NOT_FOUND);
    if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC000003Au);

    CHECK(CreateFileW(dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_ACCESS_DENIED);
    if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC00000BAu);

    CHECK(CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ, NULL, 99u, 0, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC000000Du);

    /* ReadFile / WriteFile LastStatusValue (bogus vs wrong-type vs access denied vs broken pipe) */
    {
        char buf[8]; DWORD nio = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!ReadFile((HANDLE)(ULONG_PTR)0xDEAD0004u, buf, 4, &nio, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC0000008u);
        CHECK(!ReadFile(ev, buf, 4, &nio, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC0000024u);
        CHECK(!WriteFile(ev, "a", 1, &nio, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC0000024u);
        CloseHandle(ev);

        HANDLE pr = NULL, pw = NULL;
        CreatePipe(&pr, &pw, NULL, 0); CloseHandle(pw);
        CHECK(!ReadFile(pr, buf, 4, &nio, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
        if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC000014Bu);
        CloseHandle(pr);

        CreatePipe(&pr, &pw, NULL, 0); CloseHandle(pr);
        CHECK(!WriteFile(pw, "a", 1, &nio, NULL) && GetLastError() == ERROR_NO_DATA);
        if (pGetLsv) CHECK((DWORD)pGetLsv() == 0xC00000B1u);
        CloseHandle(pw);
    }

    /* NTFS ADS: write/read :$DATA, enum streams, bad stream type, delete cascade */
    {
        WCHAR ps1[MAX_PATH + 64], ps1d[MAX_PATH + 64], ps2[MAX_PATH + 64], pbad[MAX_PATH + 64];
        swprintf(ps1,  MAX_PATH + 64, L"%ls:stream1", f1);
        swprintf(ps1d, MAX_PATH + 64, L"%ls:stream1:$DATA", f1);
        swprintf(ps2,  MAX_PATH + 64, L"%ls:s2", f1);
        swprintf(pbad, MAX_PATH + 64, L"%ls:bad:$BOGUSTYPE", f1);

        HANDLE hs1 = CreateFileW(ps1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hs1 != INVALID_HANDLE_VALUE);
        if (hs1 != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hs1, "STREAM_ONE_DATA", 15, &nw, NULL); CloseHandle(hs1); }

        HANDLE hs2 = CreateFileW(ps2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hs2 != INVALID_HANDLE_VALUE);
        if (hs2 != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hs2, "XY", 2, &nw, NULL); CloseHandle(hs2); }

        HANDLE hr1 = CreateFileW(ps1d, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hr1 != INVALID_HANDLE_VALUE);
        if (hr1 != INVALID_HANDLE_VALUE) {
            char rb[32] = {0}; DWORD nr = 0;
            CHECK(ReadFile(hr1, rb, sizeof rb, &nr, NULL) && nr == 15 && memcmp(rb, "STREAM_ONE_DATA", 15) == 0);
            CloseHandle(hr1);
        }

        if (pFindFirstStreamW && pFindNextStreamW) {
            W851_STREAM_DATA sd; memset(&sd, 0, sizeof sd);
            HANDLE hf = pFindFirstStreamW(f1, 0, &sd, 0);
            int cnt = 0; unsigned mask = 0;
            CHECK(hf != INVALID_HANDLE_VALUE);
            if (hf != INVALID_HANDLE_VALUE) {
                do {
                    cnt++;
                    if (_wcsicmp(sd.cStreamName, L"::$DATA") == 0 && sd.StreamSize == 8) mask |= 1u;
                    else if (_wcsicmp(sd.cStreamName, L":stream1:$DATA") == 0 && sd.StreamSize == 15) mask |= 2u;
                    else if (_wcsicmp(sd.cStreamName, L":s2:$DATA") == 0 && sd.StreamSize == 2) mask |= 4u;
                } while (pFindNextStreamW(hf, &sd));
                FindClose(hf);
            }
            CHECK(cnt == 3 && mask == 7u);
        }

        HANDLE hb = CreateFileW(pbad, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hb == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
        if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);

        /* Review fixes: \??\ and \\?\GLOBALROOT\??\ prefixes work; dot/dotdot ADS paths are rejected */
        WCHAR pnt[MAX_PATH + 64], pgr[MAX_PATH + 64], pdot[MAX_PATH + 64], pdot2[MAX_PATH + 64];
        swprintf(pnt,   MAX_PATH + 64, L"\\??\\%ls", f1);
        swprintf(pgr,   MAX_PATH + 64, L"\\\\?\\GLOBALROOT\\??\\%ls", f1);
        swprintf(pdot,  MAX_PATH + 64, L"%ls\\.:evil", dir);
        swprintf(pdot2, MAX_PATH + 64, L"%ls\\..:evil", dir);
        CHECK(GetFileAttributesW(pnt) != INVALID_FILE_ATTRIBUTES);
        CHECK(GetFileAttributesW(pgr) != INVALID_FILE_ATTRIBUTES);
        HANDLE hgr = CreateFileW(pgr, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hgr != INVALID_HANDLE_VALUE);
        if (hgr != INVALID_HANDLE_VALUE) CloseHandle(hgr);
        HANDLE he1 = CreateFileW(L"C:\\.:evil", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(he1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
        if (he1 != INVALID_HANDLE_VALUE) CloseHandle(he1);
        HANDLE he2 = CreateFileW(pdot, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(he2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
        if (he2 != INVALID_HANDLE_VALUE) CloseHandle(he2);
        HANDLE he3 = CreateFileW(pdot2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(he3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME);
        if (he3 != INVALID_HANDLE_VALUE) CloseHandle(he3);

        CHECK(DeleteFileW(f1));
        HANDLE gone = CreateFileW(ps1, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(gone == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
        if (gone != INVALID_HANDLE_VALUE) CloseHandle(gone);
    }

    /* POSIX delete: bad flags -> ERROR_NOT_SUPPORTED; classic delete-pending -> ERROR_ACCESS_DENIED */
    if (pSetFileInfo) {
        WCHAR pd[MAX_PATH + 48];
        swprintf(pd, MAX_PATH + 48, L"%ls\\pdel.txt", dir);
        HANDLE hw = CreateFileW(pd, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hw, "CLS", 3, &nw, NULL); CloseHandle(hw); }
        HANDLE h1 = CreateFileW(pd, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE h2 = CreateFileW(pd, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE);
        if (h1 != INVALID_HANDLE_VALUE) {
            W851_DISP_EX badf = { 0x80000000u };
            CHECK(!pSetFileInfo(INVALID_HANDLE_VALUE, 21, &badf, sizeof badf) && GetLastError() == ERROR_INVALID_HANDLE);
            CHECK(!pSetFileInfo(h1, 21, &badf, sizeof badf) && GetLastError() == ERROR_NOT_SUPPORTED);
            W851_DISP_EX del = { 0x1u };
            CHECK(pSetFileInfo(h1, 21, &del, sizeof del));
            CloseHandle(h1);
        }
        HANDLE hn = CreateFileW(pd, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hn == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
        if (hn != INVALID_HANDLE_VALUE) CloseHandle(hn);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(pd);
    }

    /* Symlink FILE_ATTRIBUTE_REPARSE_POINT */
    if (pCreateSymlinkW) {
        WCHAR pt[MAX_PATH + 48], pl[MAX_PATH + 48];
        swprintf(pt, MAX_PATH + 48, L"%ls\\sym_t.txt", dir);
        swprintf(pl, MAX_PATH + 48, L"%ls\\sym_l.txt", dir);
        HANDLE ht = CreateFileW(pt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ht != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(ht, "SYMTARGET", 9, &nw, NULL); CloseHandle(ht); }
        if (pCreateSymlinkW(pl, pt, 0x2u)) {
            DWORD attr = GetFileAttributesW(pl);
            CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
            DeleteFileW(pl);
        }
        DeleteFileW(pt);
    }

    /* Sparse: FSCTL_SET_ZERO_DATA + read hole + FSCTL_QUERY_ALLOCATED_RANGES */
    {
        WCHAR psp[MAX_PATH + 48];
        swprintf(psp, MAX_PATH + 48, L"%ls\\sparse.bin", dir);
        HANDLE hs = CreateFileW(psp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE);
        if (hs != INVALID_HANDLE_VALUE) {
            DWORD br = 0;
            CHECK(DeviceIoControl(hs, 0x000900C4u, NULL, 0, NULL, 0, &br, NULL));
            BYTE *blk = (BYTE *)malloc(65536);
            memset(blk, 0x5A, 65536);
            for (int i = 0; i < 4; i++) { DWORD nw = 0; WriteFile(hs, blk, 65536, &nw, NULL); }
            free(blk);
            W851_ZERO_DATA zd; zd.FileOffset.QuadPart = 65536; zd.BeyondFinalZero.QuadPart = 196608;
            CHECK(DeviceIoControl(hs, 0x000980C8u, &zd, sizeof zd, NULL, 0, &br, NULL));
            BYTE b0[16] = {0}, b1[16]; memset(b1, 0xFF, sizeof b1);
            DWORD n0 = 0, n1 = 0;
            SetFilePointer(hs, 0, NULL, FILE_BEGIN); ReadFile(hs, b0, 16, &n0, NULL);
            SetFilePointer(hs, 65536, NULL, FILE_BEGIN); ReadFile(hs, b1, 16, &n1, NULL);
            CHECK(n0 == 16 && b0[0] == 0x5A && n1 == 16 && b1[0] == 0x00);
            W851_ALLOC_RANGE qr, out[8];
            qr.FileOffset.QuadPart = 0; qr.Length.QuadPart = 262144;
            memset(out, 0, sizeof out);
            CHECK(DeviceIoControl(hs, 0x000940CFu, &qr, sizeof qr, out, sizeof out, &br, NULL));
            DWORD n = br / sizeof(W851_ALLOC_RANGE);
            CHECK(n == 2 && out[0].FileOffset.QuadPart == 0 && out[0].Length.QuadPart == 65536 &&
                  out[1].FileOffset.QuadPart == 196608 && out[1].Length.QuadPart == 65536);
            CloseHandle(hs);
        }
        DeleteFileW(psp);
    }

    /* ReadDirectoryChangesW small-buf overflow -> GetOverlappedResult == TRUE, br == 0 */
    {
        WCHAR wd[MAX_PATH + 48], fa[MAX_PATH + 96];
        swprintf(wd, MAX_PATH + 48, L"%ls\\w_ovf", dir);
        CreateDirectoryW(wd, NULL);
        swprintf(fa, MAX_PATH + 96, L"%ls\\long_overflow_filename_123456.txt", wd);
        HANDLE hd = CreateFileW(wd, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        DWORD tiny[4] = {0}, br = 0xdead;
        if (hd != INVALID_HANDLE_VALUE && ev) {
            BOOL st = ReadDirectoryChangesW(hd, tiny, sizeof tiny, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            HANDLE hf = CreateFileW(fa, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            DWORD wr = st ? WaitForSingleObject(ev, 1500) : WAIT_FAILED;
            BOOL gor = (wr == WAIT_OBJECT_0) ? GetOverlappedResult(hd, &ov, &br, FALSE) : FALSE;
            CHECK(gor == TRUE && br == 0);
        }
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        if (ev) CloseHandle(ev);
        DeleteFileW(fa);
        RemoveDirectoryW(wd);
    }

    RemoveDirectoryW(dir);
}

/* ---- 4. Pipe busy timeout & ImpersonateNamedPipeClient before/after read ---- */
static void test_pipe_and_impersonate(void)
{
    WCHAR pbusy[128], pimp[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(pbusy, 128, L"\\\\.\\pipe\\tt_w851_busy_%lu", (unsigned long)pid);
    swprintf(pimp,  128, L"\\\\.\\pipe\\tt_w851_imp_%lu",  (unsigned long)pid);

    HANDLE hs = CreateNamedPipeW(pbusy, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 256, 256, 50, NULL);
    HANDLE hc = CreateFileW(pbusy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE);
    {
        char ob[16]; DWORD nr = 0;
        CHECK(!CallNamedPipeW(pbusy, (LPVOID)"A", 1, ob, sizeof ob, &nr, 40));
        CHECK(GetLastError() == ERROR_PIPE_BUSY);
        CHECK(!WaitNamedPipeW(pbusy, 40));
        CHECK(GetLastError() == ERROR_SEM_TIMEOUT);
    }
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

    hs = CreateNamedPipeW(pimp, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                          1, 256, 256, 1000, NULL);
    hc = CreateFileW(pimp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE);
    CHECK(!ImpersonateNamedPipeClient(hs) && GetLastError() == ERROR_CANNOT_IMPERSONATE);
    {
        DWORD nw = 0, nr = 0; char b = 0;
        WriteFile(hc, "I", 1, &nw, NULL);
        ReadFile(hs, &b, 1, &nr, NULL);
    }
    CHECK(ImpersonateNamedPipeClient(hs));
    HANDLE ht = NULL;
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht) && ht != NULL);
    if (ht) CloseHandle(ht);
    CHECK(RevertToSelf());
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
}

/* ---- 5. Registry CopyTree descendant cycle & dangling symlink ---- */
static void test_registry(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LSTATUS (WINAPI *pCopyTreeW)(HKEY, LPCWSTR, HKEY) =
        (LSTATUS (WINAPI *)(HKEY, LPCWSTR, HKEY))GetProcAddress(adv, "RegCopyTreeW");
    LSTATUS (WINAPI *pDelTreeW)(HKEY, LPCWSTR) =
        (LSTATUS (WINAPI *)(HKEY, LPCWSTR))GetProcAddress(adv, "RegDeleteTreeW");
    fn_NtDeleteKey pNtDeleteKey = (fn_NtDeleteKey)GetProcAddress(nt, "NtDeleteKey");

    WCHAR root[128];
    swprintf(root, 128, L"Software\\tt_w851_reg_%lu", (unsigned long)GetCurrentProcessId());
    if (pDelTreeW) pDelTreeW(HKEY_CURRENT_USER, root);
    HKEY hRoot = NULL, hSrc = NULL, hSub = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, root, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hRoot, NULL) == ERROR_SUCCESS);
    if (!hRoot) return;

    RegCreateKeyExW(hRoot, L"src", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSrc, NULL);
    RegCreateKeyExW(hSrc, L"sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSub, NULL);
    if (pCopyTreeW && hSrc && hSub) {
        CHECK(pCopyTreeW(hSrc, NULL, hSrc) == ERROR_SUCCESS);
        CHECK(pCopyTreeW(hSrc, NULL, hSub) == ERROR_INVALID_PARAMETER);
    }
    if (hSub) RegCloseKey(hSub);
    if (hSrc) RegCloseKey(hSrc);

    /* Dangling symlink into \REGISTRY\USER root hive -> ERROR_ACCESS_DENIED on transparent open */
    HKEY hdl = NULL, htr = NULL, hol = NULL;
    const WCHAR *bad_nt = L"\\REGISTRY\\USER\\tt_w851_nonexistent_target_key";
    CHECK(RegCreateKeyExW(hRoot, L"dlink", 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &hdl, NULL) == ERROR_SUCCESS);
    if (hdl) {
        RegSetValueExW(hdl, L"SymbolicLinkValue", 0, REG_LINK,
                       (const BYTE *)bad_nt, (DWORD)(wcslen(bad_nt) * sizeof(WCHAR)));
        RegCloseKey(hdl);
    }
    CHECK(RegOpenKeyExW(hRoot, L"dlink", 0, KEY_READ, &htr) == ERROR_ACCESS_DENIED);
    CHECK(RegOpenKeyExW(hRoot, L"dlink", REG_OPTION_OPEN_LINK, DELETE | KEY_READ, &hol) == ERROR_SUCCESS);
    if (htr) RegCloseKey(htr);
    if (hol) { if (pNtDeleteKey) pNtDeleteKey(hol); RegCloseKey(hol); }

    RegCloseKey(hRoot);
    if (pDelTreeW) pDelTreeW(HKEY_CURRENT_USER, root);
}

int main(void)
{
#ifdef _WIN64
    test_x64_dispatchers_and_walk();
#endif
    test_raise_status_and_de();
    test_filesystem();
    test_pipe_and_impersonate();
    test_registry();
    if (fails) { printf("WAVE_851 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_851 OK\n");
    return 0;
}
