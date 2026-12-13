/* Wave 866: Pass 27 Newly Discovered Win26100 Invariants regression test.
 *   1. kernel32 ordinal #1 vs #97 via builtin PE EAT lookup (no VxDCall hole shift)
 *   2. DuplicateHandle & NtDuplicateObject reject token pseudo-handles (-4/-5/-6) even while impersonating
 *   3. RtlIsNameInExpression mid-string DOS_STAR ('<') matching (FOO<BAR vs foo.bar)
 *   4. RtlQueryAtomInAtomTable(NULL name, valid &len) succeeds and leaves *len unchanged
 *   5. NtQueryWnfStateData on unregistered well-known state name -> STATUS_OBJECT_NAME_NOT_FOUND (no clobber)
 *   6. CreateFileW("C:\\:evil", OPEN_EXISTING) -> ERROR_FILE_NOT_FOUND (keeping . / .. / bad syntax -> 123)
 *   7. RichEdit EM_GETTEXTLENGTHEX matrix (GTL_NUMBYTES + CP_ACP == 2*chars, GTL_PRECISE + CP_ACP == encoded bytes)
 *   8. GetProcessInformation(ProcessAppMemoryInfo) small->0x18/0xC0000004, NULL/RO->AV; GetExitCodeThread(cur, NULL)->AV
 *   9. CryptographicBuffer::DecodeFromBase64String: empty->S_OK/NULL, unpadded "ABC"->S_OK/blen=2, invalid->0x80090005
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <richedit.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { uint64_t avail, priv, peak, tot; } APPMEM_;

typedef NTSTATUS_ (NTAPI *fn_RtlGetLastNtStatus)(void);
typedef ULONG     (NTAPI *fn_RtlSetLastErrorFromStatus)(NTSTATUS_);
typedef NTSTATUS_ (NTAPI *fn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);
typedef BOOLEAN   (NTAPI *fn_RtlIsNameInExpression)(const USTR_ *, const USTR_ *, BOOLEAN, const WCHAR *);
typedef NTSTATUS_ (NTAPI *fn_RtlCreateAtomTable)(ULONG, void **);
typedef NTSTATUS_ (NTAPI *fn_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
typedef NTSTATUS_ (NTAPI *fn_RtlQueryAtomInAtomTable)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
typedef NTSTATUS_ (NTAPI *fn_RtlDestroyAtomTable)(void *);
typedef NTSTATUS_ (NTAPI *fn_NtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);
typedef BOOL      (WINAPI *fn_GetProcessInformation)(HANDLE, ULONG, void *, DWORD);
typedef HRESULT   (WINAPI *fn_RoInitialize)(ULONG);
typedef void      (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT   (WINAPI *fn_RoGetActivationFactory)(void *, const GUID *, void **);
typedef HRESULT   (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, void **);
typedef HRESULT   (WINAPI *fn_WindowsDeleteString)(void *);

static fn_RtlGetLastNtStatus pGetLsv;
static fn_RtlSetLastErrorFromStatus pSetLsv;

static void seed_lsv(void)
{
    if (pSetLsv) pSetLsv((NTSTATUS_)0x55AA8660u);
    SetLastError(0x13572468u);
}

static jmp_buf g_jmp;
static volatile int g_catch_av = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK veh_catch_av(PEXCEPTION_POINTERS ep)
{
    if (g_catch_av && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_catch_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void init_us(USTR_ *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* 1. kernel32 ordinal #1 vs #97 */
static void test_k32_ordinals(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    void *p1  = (void *)(uintptr_t)GetProcAddress(k32, (LPCSTR)(uintptr_t)1);
    void *p97 = (void *)(uintptr_t)GetProcAddress(k32, (LPCSTR)(uintptr_t)97);
    void *srw = (void *)(uintptr_t)GetProcAddress(nt, "RtlAcquireSRWLockExclusive");
    CHECK(p1 != NULL && p97 != NULL && p1 != p97, "k32 #1=%p #97=%p", p1, p97);
    CHECK(p1 == srw, "k32 #1 (%p) == ntdll!RtlAcquireSRWLockExclusive (%p)", p1, srw);

    HMODULE oa = LoadLibraryA("oleaut32.dll");
    if (oa) {
        SetLastError(0);
        CHECK(GetProcAddress(oa, (LPCSTR)(uintptr_t)1) == NULL && GetLastError() == ERROR_INVALID_ORDINAL,
              "oleaut32 #1 hole still NULL");
        FreeLibrary(oa);
    }
}

/* 2. DuplicateHandle & NtDuplicateObject on token pseudo-handles (-4/-5/-6) */
static void test_dup_pseudo_tokens(HMODULE nt)
{
    fn_NtDuplicateObject pNtDup = (fn_NtDuplicateObject)(void *)GetProcAddress(nt, "NtDuplicateObject");
    CHECK(pNtDup != NULL, "NtDuplicateObject present");
    HANDLE cur = GetCurrentProcess();
    static const LONG_PTR phs[] = { -4, -5, -6 };

    for (int imp = 0; imp < 2; imp++) {
        if (imp) CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
        for (size_t i = 0; i < 3; i++) {
            HANDLE out = (HANDLE)(uintptr_t)0x1234;
            seed_lsv();
            BOOL ok = DuplicateHandle(cur, (HANDLE)phs[i], cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
            DWORD gle = GetLastError();
            DWORD lsv = pGetLsv ? (DWORD)pGetLsv() : 0;
            CHECK(!ok && gle == ERROR_INVALID_HANDLE && lsv == 0xC0000008u && out == NULL,
                  "DuplicateHandle(%ld, imp=%d): ok=%d gle=%lu lsv=0x%08lx out=%p",
                  (long)phs[i], imp, (int)ok, (unsigned long)gle, (unsigned long)lsv, out);

            if (pNtDup) {
                out = (HANDLE)(uintptr_t)0x5678;
                NTSTATUS_ st = pNtDup(cur, (HANDLE)phs[i], cur, &out, 0, 0, DUPLICATE_SAME_ACCESS);
                CHECK((DWORD)st == 0xC0000008u && out == NULL,
                      "NtDuplicateObject(%ld, imp=%d): st=0x%08lx out=%p",
                      (long)phs[i], imp, (unsigned long)(DWORD)st, out);
            }
        }
        if (imp) CHECK(RevertToSelf(), "RevertToSelf");
    }
}

/* 3. RtlIsNameInExpression mid-string DOS_STAR ('<') */
static void test_dos_star(HMODULE nt)
{
    fn_RtlIsNameInExpression pMatch = (fn_RtlIsNameInExpression)(void *)GetProcAddress(nt, "RtlIsNameInExpression");
    CHECK(pMatch != NULL, "RtlIsNameInExpression present");
    if (!pMatch) return;

    static const struct { const WCHAR *expr; const WCHAR *name; BOOLEAN want; } cases[] = {
        { L"FOO<BAR",  L"foo.bar", TRUE  },
        { L"FOO<BAR",  L"foo.baz", FALSE },
        { L"FOO<",     L"foobar",  TRUE  },
        { L"FOO<",     L"foo.txt", FALSE },
        { L"FOO<.TXT", L"foo.txt", TRUE  },
        { L"FOO.B<",   L"foo.bar", TRUE  },
        { L"FOO.<",    L"foo.bar", TRUE  },
        { L"A>B",      L"axb",     TRUE  },
        { L"A>B",      L"a.b",     FALSE },
        { L"A>.B",     L"a.b",     TRUE  },
        { L"FOO\"",    L"foo",     TRUE  },
        { L"FOO\"",    L"foo.",    TRUE  },
        { L"FOO\"",    L"foox",    FALSE },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        USTR_ ue, un;
        init_us(&ue, cases[i].expr);
        init_us(&un, cases[i].name);
        BOOLEAN got = pMatch(&ue, &un, TRUE, NULL);
        CHECK(got == cases[i].want, "dos wildcard expr=%ls name=%ls got=%d want=%d",
              cases[i].expr, cases[i].name, (int)got, (int)cases[i].want);
    }
}

/* 4. RtlQueryAtomInAtomTable(NULL name, valid &len) */
static void test_atom_query(HMODULE nt)
{
    fn_RtlCreateAtomTable      pCreate  = (fn_RtlCreateAtomTable)(void *)GetProcAddress(nt, "RtlCreateAtomTable");
    fn_RtlAddAtomToAtomTable   pAdd     = (fn_RtlAddAtomToAtomTable)(void *)GetProcAddress(nt, "RtlAddAtomToAtomTable");
    fn_RtlQueryAtomInAtomTable pQuery   = (fn_RtlQueryAtomInAtomTable)(void *)GetProcAddress(nt, "RtlQueryAtomInAtomTable");
    fn_RtlDestroyAtomTable     pDestroy = (fn_RtlDestroyAtomTable)(void *)GetProcAddress(nt, "RtlDestroyAtomTable");
    CHECK(pCreate && pAdd && pQuery && pDestroy, "atom exports");
    if (!pCreate || !pAdd || !pQuery || !pDestroy) return;

    void *tbl = NULL;
    USHORT a = 0;
    CHECK(pCreate(37, &tbl) == 0 && tbl != NULL, "RtlCreateAtomTable");
    CHECK(pAdd(tbl, L"W866AtomEdge", &a) == 0 && a >= 0xC000u, "RtlAddAtomToAtomTable");

    ULONG ref = 99, pin = 99, len = 64;
    NTSTATUS_ st = pQuery(tbl, a, &ref, &pin, NULL, &len);
    CHECK(st == 0 && ref == 1 && pin == 0 && len == 64,
          "query(NULL, &len=64): st=0x%08lx ref=%lu pin=%lu len=%lu",
          (unsigned long)(DWORD)st, (unsigned long)ref, (unsigned long)pin, (unsigned long)len);

    ref = 77; pin = 77;
    st = pQuery(tbl, a, &ref, &pin, NULL, NULL);
    CHECK((DWORD)st == 0xC0000005u && ref == 77 && pin == 77,
          "query(NULL, NULL): st=0x%08lx ref=%lu pin=%lu",
          (unsigned long)(DWORD)st, (unsigned long)ref, (unsigned long)pin);

    WCHAR nbuf[8] = { 0 };
    len = 4;
    st = pQuery(tbl, a, &ref, &pin, nbuf, &len);
    CHECK(st == 0 && ref == 1 && len == 2 && nbuf[0] == L'W' && nbuf[1] == 0,
          "query(nbuf, &len=4): st=0x%08lx len=%lu", (unsigned long)(DWORD)st, (unsigned long)len);

    pDestroy(tbl);
}

/* 5. NtQueryWnfStateData on unregistered well-known state name */
static void test_wnf_wellknown(HMODULE nt)
{
    fn_NtQueryWnfStateData pWnf = (fn_NtQueryWnfStateData)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    CHECK(pWnf != NULL, "NtQueryWnfStateData present");
    if (!pWnf) return;

    const ULONGLONG wnf_key = 0x41C64E6DA3BC0074ULL;
    const ULONGLONG sn_wk = (((ULONGLONG)0x57383636u << 32) | (1u | (0u << 4) | (0u << 6) | (0x12345u << 11))) ^ wnf_key;
    ULONG stamp = 0xDEADu, sz = 64;
    BYTE buf[64] = { 0 };
    NTSTATUS_ st = pWnf(&sn_wk, NULL, NULL, &stamp, buf, &sz);
    CHECK((DWORD)st == 0xC0000034u && stamp == 0xDEADu && sz == 64,
          "wnf well-known unwritten: st=0x%08lx stamp=%lu sz=%lu",
          (unsigned long)(DWORD)st, (unsigned long)stamp, (unsigned long)sz);

    /* WNF_SHEL_FOREGROUND remains queryable */
    const ULONGLONG sn_fg = 0x0D83063EA3BC7875ULL;
    sz = sizeof(buf);
    st = pWnf(&sn_fg, NULL, NULL, &stamp, buf, &sz);
    CHECK(st == 0, "WNF_SHEL_FOREGROUND st=0x%08lx", (unsigned long)(DWORD)st);
}

/* 6. ADS root colon path C:\:evil */
static void test_ads_root_colon(void)
{
    static const struct { const WCHAR *path; DWORD want_gle; } cases[] = {
        { L"C:\\:evil",      ERROR_FILE_NOT_FOUND },
        { L"C:\\.:evil",     ERROR_INVALID_NAME   },
        { L"C:\\..:evil",    ERROR_INVALID_NAME   },
        { L"C:\\:",          ERROR_INVALID_NAME   },
        { L"C:\\:evil:bad",  ERROR_INVALID_NAME   },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        SetLastError(0);
        HANDLE h = CreateFileW(cases[i].path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(h == INVALID_HANDLE_VALUE && gle == cases[i].want_gle,
              "CreateFileW(%ls): h=%p gle=%lu want=%lu",
              cases[i].path, h, (unsigned long)gle, (unsigned long)cases[i].want_gle);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
}

/* 7. RichEdit EM_GETTEXTLENGTHEX matrix */
static void test_richedit_gtl(void)
{
    HMODULE hre = LoadLibraryA("msftedit.dll");
    LPCWSTR cls = L"RICHEDIT50W";
    if (!hre) { hre = LoadLibraryA("riched20.dll"); cls = L"RichEdit20W"; }
    CHECK(hre != NULL, "load msftedit/riched20");
    if (!hre) return;

    HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP | ES_MULTILINE,
                              0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "create RichEdit window");
    if (hw) {
        SetWindowTextW(hw, L"ab\r\ncd");
        static const struct { DWORD flags; UINT cp; LRESULT want; const char *name; } cases[] = {
            { 0u,  1200u,  5, "default/1200"  },
            { 2u,  1200u, 10, "precise/1200"  },
            { 10u, 1200u,  5, "numchars/1200" },
            { 16u, 1200u, 10, "numbytes/1200" },
            { 3u,  1200u, 12, "usecrlf/1200"  },
            { 0u,  0u,     5, "default/acp"   },
            { 2u,  0u,     5, "precise/acp"   },
            { 10u, 0u,     5, "numchars/acp"  },
            { 16u, 0u,    10, "numbytes/acp"  },
            { 3u,  0u,     6, "usecrlf/acp"   },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            GETTEXTLENGTHEX gtl = { cases[i].flags, cases[i].cp };
            LRESULT r = SendMessageW(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            CHECK(r == cases[i].want, "EM_GETTEXTLENGTHEX %s: got=%ld want=%ld",
                  cases[i].name, (long)r, (long)cases[i].want);
        }
        DestroyWindow(hw);
    }
    FreeLibrary(hre);
}

/* 8. GetProcessInformation(ProcessAppMemoryInfo) & GetExitCodeThread */
static void test_appmem_and_exitcode(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_GetProcessInformation pGPI = (fn_GetProcessInformation)(void *)GetProcAddress(k32, "GetProcessInformation");
    CHECK(pGPI != NULL, "GetProcessInformation present");
    HANDLE cur = GetCurrentProcess();

    if (pGPI) {
        APPMEM_ ami;
        memset(&ami, 0, sizeof(ami));
        seed_lsv();
        CHECK(!pGPI(cur, 2, &ami, 16u) && GetLastError() == ERROR_BAD_LENGTH && (!pGetLsv || (DWORD)pGetLsv() == 0xC0000004u),
              "ProcessAppMemoryInfo small -> 0x18/0xC0000004 (gle=%lu lsv=0x%08lx)",
              (unsigned long)GetLastError(), pGetLsv ? (unsigned long)(DWORD)pGetLsv() : 0ul);

        g_av_code = 0;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; pGPI(cur, 2, NULL, (DWORD)sizeof(ami)); g_catch_av = 0; }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "ProcessAppMemoryInfo(NULL) raises 0xC0000005");

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            g_av_code = 0;
            if (setjmp(g_jmp) == 0) { g_catch_av = 1; pGPI(cur, 2, ro, (DWORD)sizeof(ami)); g_catch_av = 0; }
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "ProcessAppMemoryInfo(RO) raises 0xC0000005");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    g_av_code = 0;
    if (setjmp(g_jmp) == 0) { g_catch_av = 1; GetExitCodeThread(GetCurrentThread(), NULL); g_catch_av = 0; }
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetExitCodeThread(cur, NULL) raises 0xC0000005");

    DWORD ec = 0;
    seed_lsv();
    CHECK(!GetExitCodeThread((HANDLE)(uintptr_t)0xdeadbeefu, &ec) &&
          GetLastError() == ERROR_INVALID_HANDLE && (!pGetLsv || (DWORD)pGetLsv() == 0xC0000008u),
          "GetExitCodeThread(bogus) -> 6/0xC0000008");
}

/* 9. CryptographicBuffer::DecodeFromBase64String */
#define VTBL(p) (*(void ***)(p))
#define M(p, s, r, a) ((r (WINAPI *) a)(VTBL(p)[s]))
static void test_winrt_b64(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase");
    if (!cb) return;
    fn_RoInitialize           pRoInit = (fn_RoInitialize)(void *)GetProcAddress(cb, "RoInitialize");
    fn_RoUninitialize         pRoUnin = (fn_RoUninitialize)(void *)GetProcAddress(cb, "RoUninitialize");
    fn_RoGetActivationFactory pRoFac  = (fn_RoGetActivationFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    fn_WindowsCreateString    pWCr    = (fn_WindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_WindowsDeleteString    pWDel   = (fn_WindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRoInit && pRoUnin && pRoFac && pWCr && pWDel, "combase WinRT exports");
    if (!pRoInit || !pRoUnin || !pRoFac || !pWCr || !pWDel) { FreeLibrary(cb); return; }

    HRESULT hr_ro = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID iid_cbstat = {0x320B7E22u,0x3CB0u,0x4CDFu,{0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB}};
    void *cid = NULL, *fac = NULL;
    pWCr(L"Windows.Security.Cryptography.CryptographicBuffer", 49, &cid);
    if (cid) { pRoFac(cid, &iid_cbstat, &fac); pWDel(cid); }
    CHECK(fac != NULL, "CryptographicBuffer statics factory");

    if (fac) {
        static const struct { const WCHAR *s; UINT32 len; HRESULT want_hr; int want_buf; UINT32 want_blen; } cases[] = {
            { L"",         0, S_OK,                   0, 0 },
            { L"SGVsbG8=", 8, S_OK,                   1, 5 },
            { L"ABC",      3, S_OK,                   1, 2 },
            { L"AB",       2, S_OK,                   1, 1 },
            { L"a",        1, (HRESULT)0x80090005u,   0, 0 },
            { L"AB@D",     4, (HRESULT)0x80090005u,   0, 0 },
            { L"A=BC",     4, (HRESULT)0x80090005u,   0, 0 },
            { L"AB=",      3, (HRESULT)0x80090005u,   0, 0 },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            void *hin = NULL, *ibuf = (void *)(uintptr_t)0x1234;
            if (cases[i].len > 0) pWCr(cases[i].s, cases[i].len, &hin);
            HRESULT hr = M(fac, 13, HRESULT, (void *, void *, void **))(fac, hin, &ibuf);
            UINT32 blen = 0;
            if (SUCCEEDED(hr) && ibuf) M(ibuf, 7, HRESULT, (void *, UINT32 *))(ibuf, &blen);
            CHECK(hr == cases[i].want_hr && (ibuf != NULL) == cases[i].want_buf && blen == cases[i].want_blen,
                  "b64('%ls'): hr=0x%08lx buf=%d blen=%u (want hr=0x%08lx buf=%d blen=%u)",
                  cases[i].s, (unsigned long)(DWORD)hr, ibuf != NULL ? 1 : 0, (unsigned)blen,
                  (unsigned long)(DWORD)cases[i].want_hr, cases[i].want_buf, (unsigned)cases[i].want_blen);
            if (hin) pWDel(hin);
            if (ibuf) M(ibuf, 2, ULONG, (void *))(ibuf);
        }
        M(fac, 2, ULONG, (void *))(fac);
    }
    if (SUCCEEDED(hr_ro)) pRoUnin();
    FreeLibrary(cb);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pGetLsv = (fn_RtlGetLastNtStatus)(void *)GetProcAddress(nt, "RtlGetLastNtStatus");
    pSetLsv = (fn_RtlSetLastErrorFromStatus)(void *)GetProcAddress(nt, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch_av);

    test_k32_ordinals();
    test_dup_pseudo_tokens(nt);
    test_dos_star(nt);
    test_atom_query(nt);
    test_wnf_wellknown(nt);
    test_ads_root_colon();
    test_richedit_gtl();
    test_appmem_and_exitcode();
    test_winrt_b64();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "WAVE_866 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_866 OK\n");
    return 0;
}
