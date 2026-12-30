/* Regression test for Bug Hunt 51 P1 perf + i386 ABI + Win11 security/PEB batch:
 * - H51-PRF-01: same-thread SendMessageW fast path
 * - H51-PRF-03: text_shared fast paths on wide/glyph-index width & GetGlyphIndicesW/A
 * - H51-PRF-05: CreateRectRgnIndirect / CreateEllipticRgnIndirect / RoundRect 32bpp fast path
 * - H51-PRF-10: LVM_GETGROUPINFO(LVGF_ITEMS) cached counts/first-item & invalidation
 * - H51-ABI-02: i386 < 2 GiB pointers for ws2_32 legacy DNS/inet_ntoa/proto & msvcrt/ucrtbase time/tz
 * - H51-ABI-05: OBJ_PERMANENT & SeSecurityPrivilege precedence on NtCreateCpuPartition,
 *               NtCreateLowBoxToken, NtDuplicateToken, DuplicateTokenEx
 * - H51-ABI-06: live PEB->SessionId in NtQueryObject(ObjectNameInformation) for named objects
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef _WIN64
#define CHECK_LOW_PTR(p, label) CHECK((p) != NULL && (uintptr_t)(p) < 0x80000000u, "%s ptr=%p >= 2 GiB", label, (const void *)(p))
#else
#define CHECK_LOW_PTR(p, label) CHECK((p) != NULL, "%s ptr is NULL", label)
#endif

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

static DWORD WINAPI ws2_crt_worker(LPVOID unused)
{
    (void)unused;
    struct in_addr ia;
    ia.s_addr = 0x04030201u; /* 1.2.3.4 */
    char *s = inet_ntoa(ia);
    CHECK_LOW_PTR(s, "worker inet_ntoa");
    if (s) CHECK(strcmp(s, "1.2.3.4") == 0, "worker inet_ntoa=%s", s);

    struct protoent *pe = getprotobynumber(6);
    CHECK_LOW_PTR(pe, "worker getprotobynumber(6)");
    if (pe) {
        CHECK_LOW_PTR(pe->p_name, "worker pe->p_name");
        CHECK_LOW_PTR(pe->p_aliases, "worker pe->p_aliases");
        CHECK(pe->p_proto == 6, "worker pe->p_proto=%d", pe->p_proto);
    }

    int64_t t64 = 1700000000LL;
    HMODULE msv = GetModuleHandleA("msvcrt.dll");
    if (!msv) msv = LoadLibraryA("msvcrt.dll");
    if (msv) {
        typedef struct tm *(__cdecl *lt64_t)(const int64_t *);
        lt64_t p_lt64 = (lt64_t)GetProcAddress(msv, "_localtime64");
        lt64_t p_gm64 = (lt64_t)GetProcAddress(msv, "_gmtime64");
        if (p_lt64) {
            struct tm *tm1 = p_lt64(&t64);
            CHECK_LOW_PTR(tm1, "worker _localtime64");
        }
        if (p_gm64) {
            struct tm *tm2 = p_gm64(&t64);
            CHECK_LOW_PTR(tm2, "worker _gmtime64");
            if (tm2) CHECK(tm2->tm_year == 123, "worker gmtime year=%d", tm2->tm_year);
        }
    }
    return 0;
}

static void test_abi02_ws2_and_crt(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    struct in_addr ia;
    ia.s_addr = 0x0100007Fu; /* 127.0.0.1 */
    char *s = inet_ntoa(ia);
    CHECK_LOW_PTR(s, "inet_ntoa");
    if (s) CHECK(strcmp(s, "127.0.0.1") == 0, "inet_ntoa=%s", s);

    struct protoent *pe = getprotobynumber(6);
    CHECK_LOW_PTR(pe, "getprotobynumber(6)");
    if (pe) {
        CHECK_LOW_PTR(pe->p_name, "pe->p_name");
        CHECK_LOW_PTR(pe->p_aliases, "pe->p_aliases");
        if (pe->p_aliases && pe->p_aliases[0]) CHECK_LOW_PTR(pe->p_aliases[0], "pe->p_aliases[0]");
        CHECK(pe->p_proto == 6 && strcmp(pe->p_name, "tcp") == 0, "proto tcp mismatch");
    }

    struct protoent *pe2 = getprotobyname("udp");
    CHECK_LOW_PTR(pe2, "getprotobyname(udp)");
    if (pe2) CHECK(pe2->p_proto == 17, "udp proto=%d", pe2->p_proto);

    struct hostent *he = gethostbyname("localhost");
    CHECK_LOW_PTR(he, "gethostbyname(localhost)");
    if (he) {
        CHECK_LOW_PTR(he->h_name, "he->h_name");
        CHECK_LOW_PTR(he->h_addr_list, "he->h_addr_list");
        if (he->h_addr_list && he->h_addr_list[0]) CHECK_LOW_PTR(he->h_addr_list[0], "he->h_addr_list[0]");
    }

    struct servent *se = getservbyname("http", "tcp");
    if (se) {
        CHECK_LOW_PTR(se, "getservbyname(http,tcp)");
        CHECK_LOW_PTR(se->s_name, "se->s_name");
        CHECK_LOW_PTR(se->s_proto, "se->s_proto");
    }

    HMODULE msv = LoadLibraryA("msvcrt.dll");
    CHECK(msv != NULL, "LoadLibrary(msvcrt.dll)");
    if (msv) {
        typedef struct tm *(__cdecl *lt64_t)(const int64_t *);
        typedef struct tm *(__cdecl *lt32_t)(const int32_t *);
        typedef int32_t *(__cdecl *i32p_t)(void);
        typedef char **(__cdecl *cpp_t)(void);
        typedef int (__cdecl *get_i32_t)(int32_t *);

        int64_t t64 = 1700000000LL;
        int32_t t32 = 1700000000;
        lt64_t p_lt64 = (lt64_t)GetProcAddress(msv, "_localtime64");
        lt64_t p_gm64 = (lt64_t)GetProcAddress(msv, "_gmtime64");
        lt32_t p_lt32 = (lt32_t)GetProcAddress(msv, "_localtime32");
        lt32_t p_gm32 = (lt32_t)GetProcAddress(msv, "_gmtime32");
        CHECK_LOW_PTR(p_lt64 ? p_lt64(&t64) : NULL, "msvcrt _localtime64");
        CHECK_LOW_PTR(p_gm64 ? p_gm64(&t64) : NULL, "msvcrt _gmtime64");
        CHECK_LOW_PTR(p_lt32 ? p_lt32(&t32) : NULL, "msvcrt _localtime32");
        CHECK_LOW_PTR(p_gm32 ? p_gm32(&t32) : NULL, "msvcrt _gmtime32");

        i32p_t p_tz = (i32p_t)GetProcAddress(msv, "__timezone");
        i32p_t p_dl = (i32p_t)GetProcAddress(msv, "__daylight");
        i32p_t p_db = (i32p_t)GetProcAddress(msv, "__dstbias");
        cpp_t  p_tn = (cpp_t)GetProcAddress(msv, "__tzname");
        get_i32_t p_get_tz = (get_i32_t)GetProcAddress(msv, "_get_timezone");

        int32_t *tzp = p_tz ? p_tz() : NULL;
        int32_t *dlp = p_dl ? p_dl() : NULL;
        int32_t *dbp = p_db ? p_db() : NULL;
        char   **tnp = p_tn ? p_tn() : NULL;
        CHECK_LOW_PTR(tzp, "msvcrt __timezone()");
        CHECK_LOW_PTR(dlp, "msvcrt __daylight()");
        CHECK_LOW_PTR(dbp, "msvcrt __dstbias()");
        CHECK_LOW_PTR(tnp, "msvcrt __tzname()");
        if (tnp) {
            CHECK_LOW_PTR(tnp[0], "msvcrt __tzname()[0]");
            CHECK_LOW_PTR(tnp[1], "msvcrt __tzname()[1]");
        }
        /* Verify zero split-brain between *__timezone() and _get_timezone() */
        if (tzp && p_get_tz) {
            int32_t orig = *tzp, got = 0;
            *tzp = 12345;
            CHECK(p_get_tz(&got) == 0 && got == 12345, "_get_timezone split-brain got=%d", (int)got);
            *tzp = orig;
        }
#ifndef _WIN64
        i32p_t pp_tz = (i32p_t)GetProcAddress(msv, "__p__timezone");
        cpp_t  pp_tn = (cpp_t)GetProcAddress(msv, "__p__tzname");
        if (pp_tz) CHECK(pp_tz() == tzp, "__p__timezone != __timezone");
        if (pp_tn) CHECK(pp_tn() == tnp, "__p__tzname != __tzname");
#endif
    }

    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    if (ucrt) {
        typedef int32_t *(__cdecl *i32p_t)(void);
        typedef char **(__cdecl *cpp_t)(void);
        typedef struct tm *(__cdecl *lt64_t)(const int64_t *);
        i32p_t u_tz = (i32p_t)GetProcAddress(ucrt, "__timezone");
        cpp_t  u_tn = (cpp_t)GetProcAddress(ucrt, "__tzname");
        lt64_t u_gm = (lt64_t)GetProcAddress(ucrt, "_gmtime64");
        int64_t t64 = 1700000000LL;
        CHECK_LOW_PTR(u_tz ? u_tz() : NULL, "ucrtbase __timezone()");
        CHECK_LOW_PTR(u_tn ? u_tn() : NULL, "ucrtbase __tzname()");
        if (u_tn && u_tn()) CHECK_LOW_PTR(u_tn()[0], "ucrtbase __tzname()[0]");
        CHECK_LOW_PTR(u_gm ? u_gm(&t64) : NULL, "ucrtbase _gmtime64");
    }

    HANDLE th = CreateThread(NULL, 0, ws2_crt_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread worker");
    if (th) {
        WaitForSingleObject(th, 10000);
        CloseHandle(th);
    }
    WSACleanup();
}

static void test_abi05_security_precedence(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll");
    if (!ntdll) return;

    /* 1. NtCreateCpuPartition: OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD; reserved access ahead of SeSecurityPrivilege */
#ifdef _WIN64
    typedef NTSTATUS (WINAPI *nt_create_cpu_part_t)(HANDLE *, DWORD, const OA_ *, ULONG);
#else
    typedef NTSTATUS (WINAPI *nt_create_cpu_part_t)(HANDLE *, DWORD, const OA_ *, ULONG, ULONG);
#endif
    nt_create_cpu_part_t pCpuPart = (nt_create_cpu_part_t)GetProcAddress(ntdll, "NtCreateCpuPartition");
    if (pCpuPart) {
        HANDLE h = NULL;
        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.Attributes = 0x10u; /* OBJ_PERMANENT */
#ifdef _WIN64
        NTSTATUS st = pCpuPart(&h, 0x0003u, &oa, 0);
#else
        NTSTATUS st = pCpuPart(&h, 0x0003u, &oa, 0, 0);
#endif
        CHECK(st == (NTSTATUS)0xC0000061, "NtCreateCpuPartition(OBJ_PERMANENT) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);

        h = NULL;
        oa.Attributes = 0;
#ifdef _WIN64
        st = pCpuPart(&h, 0x04000000u | 0x01000000u, &oa, 0);
#else
        st = pCpuPart(&h, 0x04000000u | 0x01000000u, &oa, 0, 0);
#endif
        CHECK(st == (NTSTATUS)0xC0000022, "NtCreateCpuPartition(reserved|SACL) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);

        h = NULL;
#ifdef _WIN64
        st = pCpuPart(&h, 0x01000000u, &oa, 0);
#else
        st = pCpuPart(&h, 0x01000000u, &oa, 0, 0);
#endif
        CHECK(st == (NTSTATUS)0xC0000061, "NtCreateCpuPartition(SACL) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
    if (!ptok) return;

    /* 2. NtCreateLowBoxToken: OBJ_PERMANENT & reserved access ahead of SeSecurityPrivilege */
    typedef NTSTATUS (WINAPI *nt_create_lowbox_t)(HANDLE *, HANDLE, DWORD, const OA_ *, const void *, ULONG, const void *, ULONG, const HANDLE *);
    nt_create_lowbox_t pLowBox = (nt_create_lowbox_t)GetProcAddress(ntdll, "NtCreateLowBoxToken");
    if (pLowBox) {
        /* Valid AppContainer package SID S-1-15-2-1-2-3-4-5-6-7 */
        BYTE pkg_sid[8 + 8 * 4];
        memset(pkg_sid, 0, sizeof pkg_sid);
        pkg_sid[0] = 1; pkg_sid[1] = 8; pkg_sid[7] = 15;
        DWORD subs[8] = { 2, 1, 2, 3, 4, 5, 6, 7 };
        memcpy(pkg_sid + 8, subs, sizeof subs);

        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.Attributes = 0x10u; /* OBJ_PERMANENT */
        HANDLE h = NULL;
        NTSTATUS st = pLowBox(&h, ptok, TOKEN_QUERY, &oa, pkg_sid, 0, NULL, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000061, "NtCreateLowBoxToken(OBJ_PERMANENT) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);

        oa.Attributes = 0;
        h = NULL;
        st = pLowBox(&h, ptok, 0x04000000u | 0x01000000u, &oa, pkg_sid, 0, NULL, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000022, "NtCreateLowBoxToken(reserved|SACL) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);

        h = NULL;
        st = pLowBox(&h, ptok, 0x01000000u, &oa, pkg_sid, 0, NULL, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000061, "NtCreateLowBoxToken(SACL) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    /* 3. NtDuplicateToken & DuplicateTokenEx */
    typedef NTSTATUS (WINAPI *nt_dup_tok_t)(HANDLE, DWORD, OA_ *, BOOLEAN, int, HANDLE *);
    nt_dup_tok_t pNtDup = (nt_dup_tok_t)GetProcAddress(ntdll, "NtDuplicateToken");
    if (pNtDup) {
        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.Attributes = 0x10u; /* OBJ_PERMANENT */
        HANDLE h = NULL;
        NTSTATUS st = pNtDup(ptok, TOKEN_QUERY, &oa, FALSE, TokenPrimary, &h);
        CHECK(st == (NTSTATUS)0xC0000061, "NtDuplicateToken(OBJ_PERMANENT) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);

        oa.Attributes = 0;
        h = NULL;
        st = pNtDup(ptok, 0x04000000u | 0x01000000u, &oa, FALSE, TokenPrimary, &h);
        CHECK(st == (NTSTATUS)0xC0000022, "NtDuplicateToken(reserved|SACL) st=0x%08lX", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    HANDLE out = NULL;
    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, ACCESS_SYSTEM_SECURITY, NULL, (SECURITY_IMPERSONATION_LEVEL)99, TokenImpersonation, &out),
          "DuplicateTokenEx bad level should fail");
    CHECK(GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL, "DuplicateTokenEx bad level+SACL gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, ACCESS_SYSTEM_SECURITY, NULL, SecurityImpersonation, (TOKEN_TYPE)99, &out),
          "DuplicateTokenEx bad type should fail");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "DuplicateTokenEx bad type+SACL gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, 0x04000000u | ACCESS_SYSTEM_SECURITY, NULL, SecurityImpersonation, TokenImpersonation, &out),
          "DuplicateTokenEx reserved+SACL should fail");
    CHECK(GetLastError() == ERROR_ACCESS_DENIED, "DuplicateTokenEx reserved+SACL gle=%lu", (unsigned long)GetLastError());

    HANDLE imp = NULL;
    CHECK(DuplicateTokenEx(ptok, TOKEN_DUPLICATE | TOKEN_QUERY, NULL, SecurityIdentification, TokenImpersonation, &imp),
          "DuplicateTokenEx imp");
    if (imp) {
        SetLastError(0);
        CHECK(!DuplicateTokenEx(imp, ACCESS_SYSTEM_SECURITY, NULL, SecurityImpersonation, TokenImpersonation, &out),
              "DuplicateTokenEx escalate+SACL should fail");
        CHECK(GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL, "DuplicateTokenEx escalate+SACL gle=%lu", (unsigned long)GetLastError());
        CloseHandle(imp);
    }
    CloseHandle(ptok);
}

static void test_abi06_peb_session_id(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nt_qo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef void *(WINAPI *rtl_peb_t)(void);
    nt_qo_t pNtQueryObject = (nt_qo_t)GetProcAddress(ntdll, "NtQueryObject");
    rtl_peb_t pRtlPeb = (rtl_peb_t)GetProcAddress(ntdll, "RtlGetCurrentPeb");
    CHECK(pNtQueryObject != NULL && pRtlPeb != NULL, "NtQueryObject/RtlGetCurrentPeb");
    if (!pNtQueryObject || !pRtlPeb) return;

    BYTE *peb = (BYTE *)pRtlPeb();
    ULONG *pSessionId = (ULONG *)(peb + (sizeof(void *) == 8 ? 0x2C0 : 0x1D4));
    ULONG saved = *pSessionId;

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, L"H51Abi06LiveSessionEv");
    CHECK(ev != NULL, "CreateEventW");
    if (!ev) return;

    BYTE buf[512];
    ULONG rl = 0;

    *pSessionId = 7u;
    memset(buf, 0, sizeof buf);
    NTSTATUS st = pNtQueryObject(ev, 1 /* ObjectNameInformation */, buf, sizeof buf, &rl);
    USTR_ *u = (USTR_ *)buf;
    CHECK(st == 0 && u->Buffer != NULL, "NtQueryObject(session=7) st=0x%08lX", (unsigned long)st);
    if (st == 0 && u->Buffer) {
        CHECK(wcscmp(u->Buffer, L"\\Sessions\\7\\BaseNamedObjects\\H51Abi06LiveSessionEv") == 0,
              "session=7 name mismatch");
    }

    *pSessionId = 0u;
    memset(buf, 0, sizeof buf);
    st = pNtQueryObject(ev, 1, buf, sizeof buf, &rl);
    CHECK(st == 0 && u->Buffer != NULL, "NtQueryObject(session=0) st=0x%08lX", (unsigned long)st);
    if (st == 0 && u->Buffer) {
        CHECK(wcscmp(u->Buffer, L"\\BaseNamedObjects\\H51Abi06LiveSessionEv") == 0,
              "session=0 name mismatch");
    }

    *pSessionId = saved;
    CloseHandle(ev);
}

static void test_prf03_gdi_text_shared(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                          DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
    CHECK(f != NULL, "CreateFontW");
    HGDIOBJ old = SelectObject(dc, f);

    int w1[26] = {0}, w2[26] = {0};
    CHECK(GetCharWidth32W(dc, L'A', L'Z', w1), "GetCharWidth32W #1");
    CHECK(GetCharWidth32W(dc, L'A', L'Z', w2), "GetCharWidth32W #2 (shared)");
    CHECK(memcmp(w1, w2, sizeof w1) == 0 && w1[0] > 0, "GetCharWidth32W shared parity");

    FLOAT wf1[26] = {0}, wf2[26] = {0};
    CHECK(GetCharWidthFloatW(dc, L'A', L'Z', wf1), "GetCharWidthFloatW #1");
    CHECK(GetCharWidthFloatW(dc, L'A', L'Z', wf2), "GetCharWidthFloatW #2 (shared)");
    CHECK(memcmp(wf1, wf2, sizeof wf1) == 0, "GetCharWidthFloatW shared parity");

    ABC a1[26], a2[26];
    memset(a1, 0, sizeof a1); memset(a2, 0, sizeof a2);
    CHECK(GetCharABCWidthsW(dc, L'A', L'Z', a1), "GetCharABCWidthsW #1");
    CHECK(GetCharABCWidthsW(dc, L'A', L'Z', a2), "GetCharABCWidthsW #2 (shared)");
    CHECK(memcmp(a1, a2, sizeof a1) == 0, "GetCharABCWidthsW shared parity");

    ABCFLOAT af1[4], af2[4];
    CHECK(GetCharABCWidthsFloatW(dc, L'A', L'D', af1), "GetCharABCWidthsFloatW #1");
    CHECK(GetCharABCWidthsFloatW(dc, L'A', L'D', af2), "GetCharABCWidthsFloatW #2");
    CHECK(memcmp(af1, af2, sizeof af1) == 0, "GetCharABCWidthsFloatW shared parity");

    WORD gi1[6] = {0}, gi2[6] = {0};
    WCHAR sample[6] = { L'H', L'e', L'l', L'l', L'o', 0xFFFE };
    DWORD r1 = GetGlyphIndicesW(dc, sample, 6, gi1, GGI_MARK_NONEXISTING_GLYPHS);
    DWORD r2 = GetGlyphIndicesW(dc, sample, 6, gi2, GGI_MARK_NONEXISTING_GLYPHS);
    CHECK(r1 == 6 && r2 == 6 && memcmp(gi1, gi2, sizeof gi1) == 0 && gi1[0] != 0 && gi1[5] == 0xFFFF,
          "GetGlyphIndicesW shared parity r1=%lu r2=%lu gi0=%u gi5=0x%X", (unsigned long)r1, (unsigned long)r2, gi1[0], gi1[5]);

    WORD gia1[5] = {0}, gia2[5] = {0};
    DWORD ra1 = GetGlyphIndicesA(dc, "Hello", 5, gia1, GGI_MARK_NONEXISTING_GLYPHS);
    DWORD ra2 = GetGlyphIndicesA(dc, "Hello", 5, gia2, GGI_MARK_NONEXISTING_GLYPHS);
    CHECK(ra1 == 5 && ra2 == 5 && memcmp(gia1, gia2, sizeof gia1) == 0 && memcmp(gia1, gi1, 5 * sizeof(WORD)) == 0,
          "GetGlyphIndicesA shared parity");

    int wi1[4] = {0}, wi2[4] = {0};
    ABC abci1[4], abci2[4];
    CHECK(GetCharWidthI(dc, 0, 4, gi1, wi1), "GetCharWidthI #1");
    CHECK(GetCharWidthI(dc, 0, 4, gi1, wi2), "GetCharWidthI #2 (shared)");
    CHECK(memcmp(wi1, wi2, sizeof wi1) == 0 && wi1[0] > 0, "GetCharWidthI shared parity");

    CHECK(GetCharABCWidthsI(dc, 0, 4, gi1, abci1), "GetCharABCWidthsI #1");
    CHECK(GetCharABCWidthsI(dc, 0, 4, gi1, abci2), "GetCharABCWidthsI #2 (shared)");
    CHECK(memcmp(abci1, abci2, sizeof abci1) == 0, "GetCharABCWidthsI shared parity");

    SelectObject(dc, old);
    DeleteObject(f);
    DeleteDC(dc);
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_USER + 7) return (LRESULT)(wp * 3 + (WPARAM)lp + 1);
    return DefWindowProcW(h, m, wp, lp);
}

static void test_prf01_05_10_ui(void)
{
    /* H51-PRF-01: SendMessageW same-thread fast path + translated WM_SETTEXT/WM_GETTEXTLENGTH */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H51Prf01Wnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H51Prf01Wnd", L"Init", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw) {
        for (int i = 0; i < 32; i++) {
            LRESULT r = SendMessageW(hw, WM_USER + 7, (WPARAM)i, 5);
            CHECK(r == (LRESULT)(i * 3 + 6), "SendMessageW(WM_USER+7) i=%d r=%ld", i, (long)r);
        }
        CHECK(SetWindowTextW(hw, L"UpdatedTitle"), "SetWindowTextW");
        CHECK(GetWindowTextLengthW(hw) == 12, "GetWindowTextLengthW=%d", GetWindowTextLengthW(hw));
        DestroyWindow(hw);
    }

    /* H51-PRF-05: CreateRectRgnIndirect / CreateEllipticRgnIndirect / RoundRect(ew=0,eh=0) */
    RECT r = { 2, 3, 12, 13 };
    HRGN rr = CreateRectRgnIndirect(&r);
    HRGN er = CreateEllipticRgnIndirect(&r);
    CHECK(rr != NULL && er != NULL, "Create*RgnIndirect");
    if (rr) {
        RECT box = {0};
        CHECK(GetRgnBox(rr, &box) == SIMPLEREGION && box.left == 2 && box.right == 12, "CreateRectRgnIndirect box");
        DeleteObject(rr);
    }
    if (er) DeleteObject(er);

    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (dc && bm && bits) {
        HGDIOBJ ob = SelectObject(dc, bm);
        HBRUSH br = CreateSolidBrush(RGB(0x10, 0x20, 0x30));
        HPEN pn = CreatePen(PS_SOLID, 1, RGB(0xAA, 0xBB, 0xCC));
        HGDIOBJ obr = SelectObject(dc, br);
        HGDIOBJ opn = SelectObject(dc, pn);
        CHECK(RoundRect(dc, 2, 2, 10, 10, 0, 0), "RoundRect fast square");
        /* Border pixel (2,2) -> pen RGB(0xAA,0xBB,0xCC) = 0x00AABBCC; interior (5,5) -> brush 0x00102030 */
        CHECK((bits[2 * 16 + 2] & 0xFFFFFFu) == 0x00AABBCCu, "RoundRect border=0x%06X", bits[2 * 16 + 2] & 0xFFFFFFu);
        CHECK((bits[5 * 16 + 5] & 0xFFFFFFu) == 0x00102030u, "RoundRect interior=0x%06X", bits[5 * 16 + 5] & 0xFFFFFFu);
        SelectObject(dc, opn); SelectObject(dc, obr); SelectObject(dc, ob);
        DeleteObject(pn); DeleteObject(br); DeleteObject(bm);
    }
    if (dc) DeleteDC(dc);

    /* H51-PRF-10: LVM_GETGROUPINFO(LVGF_ITEMS) cached stats + mutation invalidation (requires ComCtl32 v6 ActCtx) */
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND lv = NULL;
    {
        static const char kMan[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
            "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
            "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\r\n";
        WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
        if (GetTempPathW(MAX_PATH, tmp)) {
            _snwprintf(mpath, MAX_PATH + 32, L"%lsh51_cc32_v6_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
            HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL);
                CloseHandle(fh);
                ACTCTXW ac;
                memset(&ac, 0, sizeof ac);
                ac.cbSize = sizeof ac;
                ac.lpSource = mpath;
                HANDLE hctx = CreateActCtxW(&ac);
                if (hctx != INVALID_HANDLE_VALUE) {
                    ULONG_PTR ck = 0;
                    if (ActivateActCtx(hctx, &ck)) {
                        lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_OVERLAPPED | LVS_REPORT, 0, 0, 200, 200,
                                             NULL, NULL, wc.hInstance, NULL);
                        DeactivateActCtx(0, ck);
                    }
                    ReleaseActCtx(hctx);
                }
                DeleteFileW(mpath);
            }
        }
    }
    CHECK(lv != NULL, "CreateWindowExW(ListView v6)");
    if (lv) {
        SendMessageW(lv, LVM_ENABLEGROUPVIEW, TRUE, 0);
        for (int gid = 10; gid <= 12; gid++) {
            LVGROUP g;
            memset(&g, 0, sizeof g);
            g.cbSize = sizeof g;
            g.mask = LVGF_GROUPID | LVGF_HEADER;
            g.iGroupId = gid;
            g.pszHeader = L"Grp";
            CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g) >= 0, "LVM_INSERTGROUP %d", gid);
        }
        /* Items: 0->10, 1->11, 2->10, 3->12, 4->11, 5->11 */
        int assign[6] = { 10, 11, 10, 12, 11, 11 };
        for (int i = 0; i < 6; i++) {
            LVITEMW it;
            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT | LVIF_GROUPID;
            it.iItem = i;
            it.pszText = L"item";
            it.iGroupId = assign[i];
            CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == i, "LVM_INSERTITEM %d", i);
        }
        int exp_cnt[3] = { 2, 3, 1 };
        int exp_first[3] = { 0, 1, 3 };
        for (int pass = 0; pass < 2; pass++) {
            for (int k = 0; k < 3; k++) {
                LVGROUP g;
                memset(&g, 0, sizeof g);
                g.cbSize = sizeof g;
                g.mask = LVGF_ITEMS;
                CHECK(SendMessageW(lv, LVM_GETGROUPINFO, (WPARAM)(10 + k), (LPARAM)&g) == 10 + k, "LVM_GETGROUPINFO pass=%d k=%d", pass, k);
                CHECK((int)g.cItems == exp_cnt[k] && g.iFirstItem == exp_first[k],
                      "group %d pass=%d got (%u,%d) want (%d,%d)", 10 + k, pass, g.cItems, g.iFirstItem, exp_cnt[k], exp_first[k]);
            }
        }
        /* Mutate: delete item 0 (group 10 -> count 1, first 1; group 11 -> first 0; group 12 -> first 2) */
        CHECK(SendMessageW(lv, LVM_DELETEITEM, 0, 0), "LVM_DELETEITEM 0");
        LVGROUP g10;
        memset(&g10, 0, sizeof g10);
        g10.cbSize = sizeof g10; g10.mask = LVGF_ITEMS;
        CHECK(SendMessageW(lv, LVM_GETGROUPINFO, 10, (LPARAM)&g10) == 10, "LVM_GETGROUPINFO after delete");
        CHECK(g10.cItems == 1 && g10.iFirstItem == 1, "after delete grp10=(%u,%d)", g10.cItems, g10.iFirstItem);
        DestroyWindow(lv);
    }
}

int main(void)
{
    test_abi02_ws2_and_crt();
    test_abi05_security_precedence();
    test_abi06_peb_session_id();
    test_prf03_gdi_text_shared();
    test_prf01_05_10_ui();
    if (g_fail) {
        fprintf(stderr, "TEST_H51_P1_PERF_ABI2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    puts("TEST_H51_P1_PERF_ABI2_1440 OK");
    return 0;
}
