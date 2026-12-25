/*
 * Topic 583 regression tests: ntdll behaviour found with Wine's conformance units.
 *   ntdll's own character functions (no locale: Latin-1 table, ASCII case folding)
 *   RtlUnicodeStringToAnsiString truncation, RtlAppendUnicodeToString without a source
 *   PEB: TlsBitmap, SessionId, ProcessParameters->CurrentDirectory
 *   environment blocks on the process heap, RtlSetCurrentEnvironment leaves the caller's block alone
 *   NtQueryObject names of window stations, desktops and ALPC ports
 *   NtAlertThreadByThreadId statuses, a completion port's last close, a thread-pool wait that closes itself
 *   NtRegisterThreadTerminatePort (LPC_CLIENT_DIED), NtNotifyChangeDirectoryFile on an overlapped handle
 *   review 583 fix pass: one session id, alert scope, the rest of the character set, directory order, cleanup group
 *   against self-closing objects, adopted environment block, unbiased interrupt time from the page, NULL I/O buffers
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } AS_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { USHORT DataLength, TotalLength, Type, DataInfoOffset; HANDLE Pid, Tid; ULONG MessageId; SIZE_T ClientViewSize; } PORT_MESSAGE_;

static HMODULE nt;
#define NTFN(ret, name, ...) ret (WINAPI *p##name)(__VA_ARGS__) = (void *)GetProcAddress(nt, #name); CHECK(p##name != NULL, #name); if (!p##name) return
#define CRTFN(ret, name, ...) ret (__cdecl *p##name)(__VA_ARGS__) = (void *)GetProcAddress(nt, #name); CHECK(p##name != NULL, #name); if (!p##name) return

static void us(US_ *u, const WCHAR *s) { u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; u->Buffer = (WCHAR *)s; }
static BYTE *peb(void) { return *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30)); }

static void test_crt(void)
{
    CRTFN(int, iswctype, WCHAR, WORD);
    CRTFN(int, iswalpha, WCHAR);
    CRTFN(int, isalpha, int);
    CRTFN(int, isprint, int);
    CRTFN(int, tolower, int);
    CRTFN(int, toupper, int);
    CRTFN(WCHAR, towlower, WCHAR);
    CRTFN(WCHAR, towupper, WCHAR);
    CRTFN(int, _wcsicmp, const WCHAR *, const WCHAR *);
    CRTFN(int, _wcsnicmp, const WCHAR *, const WCHAR *, size_t);
    CRTFN(WCHAR *, _wcslwr, WCHAR *);
    CRTFN(WCHAR *, _wcsupr, WCHAR *);

    CHECK(piswctype('A', 0xffff) == 0x181, "%x", piswctype('A', 0xffff));       /* upper, hex digit, alpha */
    CHECK(piswctype('\t', 0xffff) == 0x68, "%x", piswctype('\t', 0xffff));      /* control, space, blank */
    CHECK(piswctype(0xe9, 0xffff) == 0x102, "%x", piswctype(0xe9, 0xffff));     /* Latin-1 lower-case letter */
    CHECK(piswctype(0xd7, 0xffff) == 0x10 && piswctype(0xb2, 0xffff) == 0x14);  /* multiplication sign, superscript two */
    CHECK(piswctype(0x100, 0xffff) == 0 && piswctype(0x4e00, 0xffff) == 0);     /* nothing beyond Latin-1 has a type */
    CHECK(piswalpha('z') == 0x102 && !piswalpha('1') && !piswalpha(0x3b1));
    CHECK(pisalpha('z') == 2 && !pisalpha(0xe9) && !pisalpha(-1));              /* the narrow table is ASCII */
    CHECK(pisprint(' ') == 0x40 && !pisprint('\t') && pisprint('a') == 2);
    CHECK(ptolower('A') == 'a' && ptolower(0x141) == 0x161 && ptolower(0xc9) == 0xc9);   /* the low byte decides */
    CHECK(ptoupper('a') == 'A' && ptoupper('1') == '1');
    CHECK(ptowlower('A') == 'a' && ptowlower(0xc0) == 0xe0 && ptowlower(0xd7) == 0xd7 && ptowlower(0x100) == 0x100 && ptowlower(0x391) == 0x391);
    CHECK(ptowupper('a') == 'A' && ptowupper(0xe0) == 0xc0 && ptowupper(0x3b1) == 0x391);   /* RtlUpcaseUnicodeChar */
    CHECK(p_wcsicmp(L"abc", L"ABC") == 0);
    CHECK(p_wcsicmp(L"a", L"c") == -2 && p_wcsicmp(L"C", L"a") == 2, "%d", p_wcsicmp(L"a", L"c"));   /* the difference */
    CHECK(p_wcsicmp(L"\x00c9", L"\x00e9") == 0xc9 - 0xe9);                       /* only ASCII folds */
    CHECK(p_wcsicmp(L"", L"a") == -'a' && p_wcsnicmp(L"abX", L"ABy", 2) == 0 && p_wcsnicmp(L"abX", L"ABy", 3) == 'x' - 'y');
    CHECK(p_wcsnicmp(L"a", L"b", 0) == 0);
    WCHAR buf[8] = { 'A', 0xc9, 'z', 0x391, 0 };
    CHECK(p_wcslwr(buf) == buf && buf[0] == 'a' && buf[1] == 0xc9 && buf[3] == 0x391);
    CHECK(p_wcsupr(buf) == buf && buf[0] == 'A' && buf[2] == 'Z' && buf[1] == 0xc9);
    CHECK(p_wcslwr(NULL) == NULL && p_wcsupr(NULL) == NULL);
}

static void test_strings(void)
{
    NTFN(NTSTATUS_, RtlUnicodeStringToAnsiString, AS_ *, const US_ *, BOOLEAN);
    NTFN(NTSTATUS_, RtlAppendUnicodeToString, US_ *, const WCHAR *);
    US_ src; us(&src, L"abcdef");
    char out[16];
    AS_ a = { 9, 5, out };
    memset(out, '-', sizeof out);
    CHECK(pRtlUnicodeStringToAnsiString(&a, &src, FALSE) == (NTSTATUS_)0x80000005);   /* STATUS_BUFFER_OVERFLOW */
    CHECK(a.Length == 4 && a.MaximumLength == 5 && !memcmp(out, "abcd\0-", 6), "len %u", a.Length);
    a.Length = 9; a.MaximumLength = 7; memset(out, '-', sizeof out);
    CHECK(pRtlUnicodeStringToAnsiString(&a, &src, FALSE) == 0 && a.Length == 6 && !memcmp(out, "abcdef\0-", 8));
    a.Length = 9; a.MaximumLength = 1; memset(out, '-', sizeof out);
    CHECK(pRtlUnicodeStringToAnsiString(&a, &src, FALSE) == (NTSTATUS_)0x80000005 && a.Length == 0 && out[0] == 0 && out[1] == '-');
    a.Length = 9; a.MaximumLength = 0; memset(out, '-', sizeof out);
    CHECK(pRtlUnicodeStringToAnsiString(&a, &src, FALSE) == (NTSTATUS_)0x80000005 && out[0] == '-');   /* no room: nothing written */

    WCHAR w[8] = L"Fake012";
    US_ d = { 8, 16, w };
    CHECK(pRtlAppendUnicodeToString(&d, NULL) == 0 && d.Length == 8 && w[4] == '0');   /* nothing appended, nothing terminated */
    US_ none = { 4, 14, NULL };
    CHECK(pRtlAppendUnicodeToString(&none, NULL) == 0 && none.Length == 4);            /* (bug: wrote through the NULL Buffer) */
    d.Length = 8; d.MaximumLength = 12;
    CHECK(pRtlAppendUnicodeToString(&d, L"ab") == 0 && d.Length == 12 && w[4] == 'a' && w[5] == 'b' && w[6] == '2');   /* full: no NUL */
    d.Length = 8;
    CHECK(pRtlAppendUnicodeToString(&d, L"abc") == (NTSTATUS_)0xC0000023 && d.Length == 8);   /* STATUS_BUFFER_TOO_SMALL */
}

static void test_peb(void)
{
    struct { ULONG bits; ULONG *buf; } *bm = *(void **)(peb() + (sizeof(void *) == 8 ? 0x78 : 0x40));
    CHECK(bm != NULL);
    if (bm) {
        CHECK(bm->bits == 64 && bm->buf == (ULONG *)(peb() + (sizeof(void *) == 8 ? 0x80 : 0x44)));
        DWORD i = TlsAlloc();
        CHECK(i < 64 && (bm->buf[i / 32] & (1u << (i % 32))), "index %lu", (unsigned long)i);
        TlsFree(i);
        CHECK(i < 64 && !(bm->buf[i / 32] & (1u << (i % 32))));
    }
    DWORD session = 0xdead;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &session) && *(ULONG *)(peb() + (sizeof(void *) == 8 ? 0x2c0 : 0x1d4)) == session);

    BYTE *pp = *(BYTE **)(peb() + (sizeof(void *) == 8 ? 0x20 : 0x10));
    US_ *cd = (US_ *)(pp + (sizeof(void *) == 8 ? 0x38 : 0x24));
    WCHAR cur[MAX_PATH], tmp[MAX_PATH];
    DWORD n = GetCurrentDirectoryW(MAX_PATH, cur);
    CHECK(n && cd->Buffer && cd->MaximumLength == MAX_PATH * sizeof(WCHAR));
    if (n && cd->Buffer) {
        size_t l = cd->Length / 2;
        CHECK(l >= n && cd->Buffer[l - 1] == '\\' && !_wcsnicmp(cd->Buffer, cur, n), "%ls", cd->Buffer);
        if (GetTempPathW(MAX_PATH, tmp) && SetCurrentDirectoryW(tmp)) {
            n = GetCurrentDirectoryW(MAX_PATH, tmp);
            l = cd->Length / 2;
            CHECK(l >= n && cd->Buffer[l - 1] == '\\' && !_wcsnicmp(cd->Buffer, tmp, n), "%ls", cd->Buffer);
            SetCurrentDirectoryW(cur);
        }
    }
}

static void test_env(void)
{
    NTFN(NTSTATUS_, RtlCreateEnvironment, BOOLEAN, WCHAR **);
    NTFN(NTSTATUS_, RtlDestroyEnvironment, WCHAR *);
    NTFN(NTSTATUS_, RtlSetCurrentEnvironment, WCHAR *, WCHAR **);
    WCHAR *env = NULL, *old = NULL, *back = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &env) == 0 && env);
    if (!env) return;
    SIZE_T size = HeapSize(GetProcessHeap(), 0, env);
    CHECK(size != (SIZE_T)-1 && size >= 4, "an environment block is a process-heap block");
    WCHAR first = env[0];
    CHECK(pRtlSetCurrentEnvironment(env, &old) == 0 && old);
    CHECK(HeapSize(GetProcessHeap(), 0, env) == size && env[0] == first);   /* the process's now: still there (bug: freed) */
    if (old) {
        CHECK(pRtlSetCurrentEnvironment(old, &back) == 0);
        if (back) CHECK(pRtlDestroyEnvironment(back) == 0);
    }
    CHECK(pRtlCreateEnvironment(FALSE, &env) == 0 && env && !env[0] && pRtlDestroyEnvironment(env) == 0);

    /* a set with `old` frees nothing: the block set before comes back, with the variables as they are now (bug: a copy
     * came back and the block was freed, so the caller's own RtlDestroyEnvironment freed it a second time) */
    /* the block the process starts with is one of the process heap */
#ifdef _WIN64
    WCHAR *start = *(WCHAR **)(*(BYTE **)((BYTE *)__readgsqword(0x60) + 0x20) + 0x80);   /* PEB->ProcessParameters->Environment */
#else
    WCHAR *start = *(WCHAR **)(*(BYTE **)((BYTE *)__readfsdword(0x30) + 0x10) + 0x48);
#endif
    CHECK(HeapSize(GetProcessHeap(), 0, start) != (SIZE_T)-1);
    SetEnvironmentVariableW(L"TT583", L"one");
    WCHAR *a = NULL, *orig = NULL, *x = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &a) == 0 && a);
    if (!a) return;
    CHECK(pRtlSetCurrentEnvironment(a, &orig) == 0 && orig && orig != a);
    SetEnvironmentVariableW(L"TT583", L"two");
    CHECK(pRtlSetCurrentEnvironment(orig, &x) == 0 && x == a, "%p, not %p", x, a);
    const WCHAR *v = x ? x : L"";
    while (*v && wcsncmp(v, L"TT583=", 6)) v += wcslen(v) + 1;
    CHECK(!wcscmp(v, L"TT583=two"), "%ls", v);
    CHECK(pRtlSetCurrentEnvironment(a, &x) == 0 && x == orig && pRtlDestroyEnvironment(orig) == 0);   /* ours to free */
    /* the block moved while it was the process's (as Wine's env.c does): the set leaves the old address alone */
    const ULONG_PTR was = (ULONG_PTR)a;
    WCHAR *moved = HeapReAlloc(GetProcessHeap(), 0, a, HeapSize(GetProcessHeap(), 0, a) + (1 << 20));
    CHECK(moved && moved != a);
    x = NULL;
    if (moved) {
        /* the address it had comes back, freed as it is (Windows 10.0.26100, run9/sweep130_win26100_x86.tsv:1293
         * q1440.env2.conf583.moved: old_is_a_the_freed_address=1; run9/sweep130_win26100_x64.tsv:1293 crashes
         * C0000005 on HeapSize of the freed pointer — per docs/DECISIONS.md we do not copy freed-chunk UAF) */
        CHECK(pRtlSetCurrentEnvironment(moved, &x) == 0 && (ULONG_PTR)x == was && x != moved && HeapSize(GetProcessHeap(), 0, moved) != (SIZE_T)-1);
        CHECK(pRtlDestroyEnvironment(x) == 0 && HeapSize(GetProcessHeap(), 0, moved) != (SIZE_T)-1);
        CHECK(pRtlSetCurrentEnvironment(moved, &x) == 0 && x == moved);   /* the one it already is */
        CHECK(pRtlSetCurrentEnvironment(moved, NULL) == 0 && HeapSize(GetProcessHeap(), 0, moved) != (SIZE_T)-1);
    }
    CHECK(GetEnvironmentVariableW(L"TT583", NULL, 0) == 4 && HeapValidate(GetProcessHeap(), 0, NULL));
    SetEnvironmentVariableW(L"TT583", NULL);
}

/* Windows' upcase table has only mappings that lead back (N3 of the re-review): micro sign, dotless i, long s, final
 * sigma and their like have no upper case, dotted I and the Kelvin sign no lower case */
static void test_upcase(void)
{
    NTFN(WCHAR, RtlUpcaseUnicodeChar, WCHAR);
    NTFN(WCHAR, RtlDowncaseUnicodeChar, WCHAR);
    NTFN(NTSTATUS_, RtlUpcaseUnicodeString, US_ *, const US_ *, BOOLEAN);
    NTFN(BOOLEAN, RtlEqualUnicodeString, const US_ *, const US_ *, BOOLEAN);
    NTFN(BOOLEAN, RtlPrefixUnicodeString, const US_ *, const US_ *, BOOLEAN);
    NTFN(LONG, RtlCompareUnicodeStrings, const WCHAR *, SIZE_T, const WCHAR *, SIZE_T, BOOLEAN);
    static const WCHAR alone[] = { 0xb5, 0x131, 0x17f, 0x1c5, 0x1c8, 0x1cb, 0x1f2, 0x345, 0x3c2, 0x3d0, 0x3f5, 0x1e9b, 0x1fbe, 0xd800, 0x4e00 };
    static const WCHAR pairs[][2] = { { 'a', 'A' }, { 0xe9, 0xc9 }, { 0xff, 0x178 }, { 0x3c3, 0x3a3 }, { 0x1c6, 0x1c4 }, { 0x43f, 0x41f }, { 0xff41, 0xff21 } };
    static const WCHAR low[] = { 0x130, 0x3f4, 0x1e9e, 0x2126, 0x212a, 0x212b };
    for (size_t i = 0; i < ARRAYSIZE(alone); i++) {
        WCHAR c = alone[i], s[2] = { c, 0 }, m = 0, b[2] = { c, 0 };
        US_ su = { 2, 4, s }, du = { 0, 4, b };
        CHECK(pRtlUpcaseUnicodeChar(c) == c, "%x -> %x", c, pRtlUpcaseUnicodeChar(c));
        CHECK(pRtlUpcaseUnicodeString(&du, &su, FALSE) == 0 && b[0] == c, "string %x -> %x", c, b[0]);
        CHECK((WCHAR)(ULONG_PTR)CharUpperW((WCHAR *)(ULONG_PTR)c) == c && CharUpperBuffW(b, 1) == 1 && b[0] == c, "CharUpper %x -> %x", c, b[0]);
        CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE, s, 1, &m, 1, NULL, NULL, 0) == 1 && m == c, "LCMapString %x -> %x", c, m);
    }
    for (size_t i = 0; i < ARRAYSIZE(pairs); i++)
        CHECK(pRtlUpcaseUnicodeChar(pairs[i][0]) == pairs[i][1] && pRtlDowncaseUnicodeChar(pairs[i][1]) == pairs[i][0] &&
              CompareStringOrdinal(&pairs[i][0], 1, &pairs[i][1], 1, TRUE) == CSTR_EQUAL && FindStringOrdinal(FIND_FROMSTART, &pairs[i][0], 1, &pairs[i][1], 1, TRUE) == 0, "%x", pairs[i][0]);
    for (size_t i = 0; i < ARRAYSIZE(low); i++)
        CHECK(pRtlDowncaseUnicodeChar(low[i]) == low[i] && (WCHAR)(ULONG_PTR)CharLowerW((WCHAR *)(ULONG_PTR)low[i]) == low[i], "%x -> %x", low[i], pRtlDowncaseUnicodeChar(low[i]));
    WCHAR m = 0;
    CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"\xb5", 1, &m, 1, NULL, NULL, 0) == 1 && m == 0x39c, "linguistic: %x", m);
    /* final sigma and sigma, dotless i and I are different names */
    US_ a, b;
    us(&a, L"x\x3c2"); us(&b, L"X\x3c3");
    CHECK(!pRtlEqualUnicodeString(&a, &b, TRUE) && !pRtlPrefixUnicodeString(&a, &b, TRUE) && pRtlCompareUnicodeStrings(L"x\x3c2", 2, L"X\x3c3", 2, TRUE) > 0);
    CHECK(CompareStringOrdinal(L"\x131", 1, L"I", 1, TRUE) == CSTR_GREATER_THAN && FindStringOrdinal(FIND_FROMSTART, L"a\x131", 2, L"I", 1, TRUE) == -1);
    us(&a, L"stra\xdf\x65"); us(&b, L"STRA\xdf\x45zz");
    CHECK(pRtlPrefixUnicodeString(&a, &b, TRUE) && !pRtlPrefixUnicodeString(&a, &b, FALSE) && !pRtlPrefixUnicodeString(&b, &a, TRUE));
    CHECK(pRtlCompareUnicodeStrings(L"ab\xe9", 3, L"AB\xc9", 3, TRUE) == 0 && pRtlCompareUnicodeStrings(L"ab", 2, L"AB\xc9", 3, TRUE) < 0 && pRtlCompareUnicodeStrings(L"a", 1, L"A", 1, FALSE) > 0);
}

static void test_object_names(void)
{
    NTFN(NTSTATUS_, NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
    NTFN(NTSTATUS_, NtAlpcCreatePort, HANDLE *, OA_ *, void *);
    NTFN(NTSTATUS_, NtClose, HANDLE);
    union { US_ name; BYTE raw[600]; } b;
    ULONG len = 0;
    memset(&b, 0, sizeof b);
    CHECK(pNtQueryObject(GetProcessWindowStation(), 1, &b, sizeof b, &len) == 0 && b.name.Buffer);
    if (b.name.Buffer) {
        size_t l = b.name.Length / 2;
        CHECK(l > 19 && !wcsncmp(b.name.Buffer, L"\\Sessions\\", 10) && !wcscmp(b.name.Buffer + l - 8, L"\\WinSta0"), "%ls", b.name.Buffer);
        CHECK(wcsstr(b.name.Buffer, L"\\Windows\\WindowStations\\") != NULL && len >= sizeof(US_) + b.name.Length);
    }
    memset(&b, 0, sizeof b);
    CHECK(pNtQueryObject(GetProcessWindowStation(), 2, &b, sizeof b, &len) == 0 && b.name.Buffer && !wcscmp(b.name.Buffer, L"WindowStation"));
    memset(&b, 0, sizeof b);
    CHECK(pNtQueryObject(GetThreadDesktop(GetCurrentThreadId()), 1, &b, sizeof b, &len) == 0 && b.name.Buffer && !wcscmp(b.name.Buffer, L"\\Default"));
    memset(&b, 0, sizeof b);
    CHECK(pNtQueryObject(GetThreadDesktop(GetCurrentThreadId()), 2, &b, sizeof b, &len) == 0 && b.name.Buffer && !wcscmp(b.name.Buffer, L"Desktop"));
    CHECK(pNtQueryObject((HANDLE)(ULONG_PTR)0x4E3C, 1, &b, sizeof b, &len) == (NTSTATUS_)0xC0000008);   /* no such handle */

    US_ pn; us(&pn, L"\\BaseNamedObjects\\tt583_alpc_port");
    OA_ oa = { sizeof oa, NULL, &pn, 0, NULL, NULL };
    HANDLE port = NULL;
    CHECK(pNtAlpcCreatePort(&port, &oa, NULL) == 0 && port);
    if (port) {
        memset(&b, 0, sizeof b);
        CHECK(pNtQueryObject(port, 1, &b, sizeof b, &len) == 0 && b.name.Buffer && !wcscmp(b.name.Buffer, pn.Buffer));
        pNtClose(port);
    }
    CHECK(pNtAlpcCreatePort(&port, NULL, NULL) == 0 && port);   /* without a name: an empty one */
    if (port) {
        memset(&b, 0, sizeof b);
        CHECK(pNtQueryObject(port, 1, &b, sizeof b, &len) == 0 && b.name.Length == 0);
        pNtClose(port);
    }
}

static DWORD WINAPI nop_thread(void *arg) { (void)arg; return 0; }
static void test_alert(void)
{
    NTFN(NTSTATUS_, NtAlertThreadByThreadId, HANDLE);
    NTFN(NTSTATUS_, NtAlertMultipleThreadByThreadId, HANDLE *, ULONG, void *, void *);
    NTFN(NTSTATUS_, NtWaitForAlertByThreadId, const void *, const LARGE_INTEGER *);
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, nop_thread, NULL, 0, &tid);
    CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)tid) == 0);   /* ended, but its object lives: taken */
    CloseHandle(th);
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)0x7ffffff0) == (NTSTATUS_)0xC000000B);   /* STATUS_INVALID_CID */
    CHECK(pNtAlertThreadByThreadId(NULL) == (NTSTATUS_)0xC000000B);
    CHECK(pNtAlertMultipleThreadByThreadId(NULL, 0, NULL, NULL) == 0);
    CHECK(pNtAlertMultipleThreadByThreadId(NULL, 1, NULL, NULL) == (NTSTATUS_)0xC0000005);
    LARGE_INTEGER zero = { 0 };
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)GetCurrentThreadId()) == 0);
    CHECK(pNtWaitForAlertByThreadId(NULL, &zero) == (NTSTATUS_)0x101 /* STATUS_ALERTED */ && pNtWaitForAlertByThreadId(NULL, &zero) == (NTSTATUS_)0x102);
}

static DWORD WINAPI port_waiter(void *port) { return WaitForSingleObject((HANDLE)port, 5000); }
static void test_port_close(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL);
    if (!port) return;
    CHECK(WaitForSingleObject(port, 0) == WAIT_TIMEOUT);
    HANDLE th = CreateThread(NULL, 0, port_waiter, port, 0, NULL);
    Sleep(100);   /* the thread is in its wait */
    CloseHandle(port);
    DWORD r = 0xdead;
    CHECK(WaitForSingleObject(th, 6000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &r) && r == WAIT_OBJECT_0, "wait on the closed port: %lu", (unsigned long)r);
    CloseHandle(th);
}

static HANDLE tp_started;
static void CALLBACK self_closing_wait(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)res;
    SetEvent(tp_started);
    Sleep(200);   /* the main thread is in CloseThreadpoolCleanupGroupMembers now */
    CloseThreadpoolWait(wait);
}
static void CALLBACK self_closing_work(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx;
    SetEvent(tp_started);
    Sleep(200);
    CloseThreadpoolWork(work);
}
static DWORD WINAPI group_closer(void *group) { CloseThreadpoolCleanupGroupMembers((PTP_CLEANUP_GROUP)group, FALSE, NULL); return 0; }
static void test_threadpool(void)
{
    TP_CALLBACK_ENVIRON env;
    PTP_CLEANUP_GROUP group = CreateThreadpoolCleanupGroup();
    CHECK(group != NULL);
    if (!group) return;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, group, NULL);
    tp_started = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE fire = CreateEventA(NULL, TRUE, TRUE, NULL);
    for (int kind = 0; kind < 2; kind++) {
        if (kind == 0) {
            PTP_WAIT wait = CreateThreadpoolWait(self_closing_wait, NULL, &env);
            CHECK(wait != NULL);
            if (!wait) break;
            SetThreadpoolWait(wait, fire, NULL);
        } else {
            PTP_WORK work = CreateThreadpoolWork(self_closing_work, NULL, &env);
            CHECK(work != NULL);
            if (!work) break;
            SubmitThreadpoolWork(work);
        }
        CHECK(WaitForSingleObject(tp_started, 5000) == WAIT_OBJECT_0);
        /* the object closes itself while the group waits for its callback (bug: the group's close never returned) */
        HANDLE th = CreateThread(NULL, 0, group_closer, group, 0, NULL);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "kind %d", kind);
        CloseHandle(th);
    }
    CloseThreadpoolCleanupGroup(group);
    CloseHandle(fire); CloseHandle(tp_started);
}

static US_ lpc_name;
static DWORD WINAPI lpc_client(void *arg)
{
    (void)arg;
    NTSTATUS_ (WINAPI *pNtConnectPort)(HANDLE *, US_ *, void *, void *, void *, ULONG *, void *, ULONG *) = (void *)GetProcAddress(nt, "NtConnectPort");
    NTSTATUS_ (WINAPI *pNtRegisterThreadTerminatePort)(HANDLE) = (void *)GetProcAddress(nt, "NtRegisterThreadTerminatePort");
    SECURITY_QUALITY_OF_SERVICE qos = { sizeof qos, SecurityImpersonation, SECURITY_STATIC_TRACKING, TRUE };
    HANDLE h = NULL; ULONG max = 0;
    if (pNtConnectPort(&h, &lpc_name, &qos, NULL, NULL, &max, NULL, NULL)) return 1;
    return pNtRegisterThreadTerminatePort(h) ? 2 : 0;   /* the thread ends with the port registered */
}
static void test_terminate_port(void)
{
    NTFN(NTSTATUS_, NtCreatePort, HANDLE *, OA_ *, ULONG, ULONG, ULONG);
    NTFN(NTSTATUS_, NtReplyWaitReceivePortEx, HANDLE, ULONG_PTR *, PORT_MESSAGE_ *, PORT_MESSAGE_ *, LARGE_INTEGER *);
    NTFN(NTSTATUS_, NtAcceptConnectPort, HANDLE *, ULONG_PTR, PORT_MESSAGE_ *, BOOLEAN, void *, void *);
    NTFN(NTSTATUS_, NtCompleteConnectPort, HANDLE);
    NTFN(NTSTATUS_, NtRegisterThreadTerminatePort, HANDLE);
    NTFN(NTSTATUS_, NtClose, HANDLE);
    us(&lpc_name, L"\\BaseNamedObjects\\tt583_lpc_port");
    OA_ oa = { sizeof oa, NULL, &lpc_name, 0, NULL, NULL };
    HANDLE port = NULL, accepted = NULL;
    CHECK(pNtCreatePort(&port, &oa, 100, 100, 0) == 0 && port);
    if (!port) return;
    CHECK(pNtRegisterThreadTerminatePort(NULL) == (NTSTATUS_)0xC0000008);
    HANDLE th = CreateThread(NULL, 0, lpc_client, NULL, 0, NULL);
    union { PORT_MESSAGE_ m; BYTE raw[512]; } msg;
    bool connected = false, died = false;
    for (int i = 0; i < 4 && !died; i++) {
        LARGE_INTEGER to; to.QuadPart = -5 * 10000000LL;
        memset(&msg, 0, sizeof msg);
        NTSTATUS_ st = pNtReplyWaitReceivePortEx(port, NULL, NULL, &msg.m, &to);
        CHECK(st == 0, "receive %d: %lx", i, (unsigned long)st);
        if (st) break;
        if (msg.m.Type == 10 /* LPC_CONNECTION_REQUEST */) {
            CHECK(pNtAcceptConnectPort(&accepted, 0, &msg.m, TRUE, NULL, NULL) == 0 && pNtCompleteConnectPort(accepted) == 0);
            connected = true;
        } else if (msg.m.Type == 6 /* LPC_CLIENT_DIED */) {
            died = true;
            CHECK((DWORD)(ULONG_PTR)msg.m.Pid == GetCurrentProcessId() && msg.m.TotalLength >= sizeof(PORT_MESSAGE_));
            LONGLONG created = 0; FILETIME nowft; ULARGE_INTEGER now;
            memcpy(&created, &msg.m + 1, sizeof created);
            GetSystemTimePreciseAsFileTime(&nowft); now.LowPart = nowft.dwLowDateTime; now.HighPart = nowft.dwHighDateTime;
            CHECK(msg.m.DataLength >= sizeof created && created > 0 && (ULONGLONG)created <= now.QuadPart && now.QuadPart - (ULONGLONG)created < 600000000ull,
                  "CreateTime %lld (the thread's creation time)", (long long)created);
            FILETIME tc, te, tk, tu;
            CHECK(GetThreadTimes(th, &tc, &te, &tk, &tu) && created == ((LONGLONG)tc.dwHighDateTime << 32 | tc.dwLowDateTime),
                  "CreateTime %lld, GetThreadTimes %lld", (long long)created, (long long)((LONGLONG)tc.dwHighDateTime << 32 | tc.dwLowDateTime));
        }
    }
    CHECK(connected && died, "connected %d, LPC_CLIENT_DIED %d", connected, died);
    DWORD code = 99;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 0, "client %lu", (unsigned long)code);
    CloseHandle(th);
    if (accepted) pNtClose(accepted);
    pNtClose(port);
}

static void test_dir_notify(void)
{
    NTFN(NTSTATUS_, NtNotifyChangeDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);
    WCHAR dir[MAX_PATH], file[MAX_PATH];
    if (!GetTempPathW(MAX_PATH - 40, dir)) { CHECK(0, "no temp path"); return; }
    swprintf(dir + wcslen(dir), 32, L"tt583_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(file, MAX_PATH, L"%ls\\new.txt", dir);
    CHECK(CreateDirectoryW(dir, NULL));
    HANDLE h = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        static DWORD buf[256];
        IOSB_ io; io.Status = 0x55; io.Information = 0x66;
        /* an overlapped handle, no event, no APC: pending at once, the IO_STATUS_BLOCK untouched until the change
         * (bug: the call waited for the change; with an event the block was set to STATUS_PENDING) */
        NTSTATUS_ st = pNtNotifyChangeDirectoryFile(h, NULL, NULL, NULL, &io, buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK(st == 0x103 && io.Status == 0x55 && io.Information == 0x66, "%lx %lx", (unsigned long)st, (unsigned long)io.Status);
        HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        for (int i = 0; i < 200 && io.Status == 0x55; i++) Sleep(10);
        CHECK(io.Status == 0 && io.Information >= 12 + 14 && buf[1] == FILE_ACTION_ADDED && buf[2] == 14, "%lx %lu", (unsigned long)io.Status, (unsigned long)io.Information);
        CloseHandle(h);
    }
    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

static volatile LONG io_calls;
static void CALLBACK io_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, void *ov, ULONG err, ULONG_PTR n, PTP_IO io)
{ (void)inst; (void)ctx; (void)ov; (void)err; (void)n; (void)io; InterlockedIncrement(&io_calls); }

/* later finds of the same run: barriers, case-insensitive compare, empty appends, \??\GLOBALROOT, a read without a
 * buffer, the order of started and skipped thread pool I/O, the machine list without a process */
static void test_misc(void)
{
    NTFN(NTSTATUS_, RtlInitBarrier, void *, LONG, LONG);
    NTFN(BOOLEAN, RtlBarrier, void *, ULONG);
    NTFN(LONG, RtlCompareUnicodeString, const US_ *, const US_ *, BOOLEAN);
    NTFN(NTSTATUS_, RtlAppendUnicodeStringToString, US_ *, const US_ *);
    NTFN(NTSTATUS_, NtOpenSymbolicLinkObject, HANDLE *, ULONG, const OA_ *);
    NTFN(NTSTATUS_, NtQuerySymbolicLinkObject, HANDLE, US_ *, ULONG *);
    NTFN(NTSTATUS_, NtQuerySystemInformationEx, int, void *, ULONG, void *, ULONG, ULONG *);
    NTFN(NTSTATUS_, NtClose, HANDLE);

    SYNCHRONIZATION_BARRIER b;
    CHECK(pRtlInitBarrier(NULL, 1, -1) == (NTSTATUS_)0xC000000D);
    CHECK(pRtlInitBarrier(&b, -2, -1) == 0 && pRtlInitBarrier(&b, 1, -2) == 0);   /* ntdll takes any count and spin */
    CHECK(pRtlInitBarrier(&b, 1, -1) == 0 && pRtlBarrier(&b, 0) == 1 && pRtlBarrier(NULL, 0) == 0);
    SetLastError(0);
    CHECK(!InitializeSynchronizationBarrier(&b, 0, -1) && GetLastError() == ERROR_INVALID_PARAMETER);   /* kernel32 does not */

    US_ x, y;
    us(&x, L"\x00e9t\x00e9"); us(&y, L"\x00c9T\x00c9");
    CHECK(pRtlCompareUnicodeString(&x, &y, TRUE) == 0 && pRtlCompareUnicodeString(&x, &y, FALSE) == 0xe9 - 0xc9);
    us(&x, L"\x00b5"); us(&y, L"a");   /* the micro sign has no upper case */
    CHECK(pRtlCompareUnicodeString(&x, &y, TRUE) == 0xb5 - 'A', "%ld", pRtlCompareUnicodeString(&x, &y, TRUE));

    US_ none = { 0, 0, NULL }, dst = { 4, 14, NULL };
    CHECK(pRtlAppendUnicodeStringToString(&dst, &none) == 0 && dst.Length == 4);   /* nothing to append: no Buffer needed */
    WCHAR room[4] = { 'a', 'b', '-', '-' };
    us(&x, L"c");
    dst.Length = 4; dst.MaximumLength = 6; dst.Buffer = room;
    CHECK(pRtlAppendUnicodeStringToString(&dst, &x) == 0 && dst.Length == 6 && room[2] == 'c' && room[3] == '-');   /* full: no terminator */
    CHECK(pRtlAppendUnicodeStringToString(&dst, &x) == (NTSTATUS_)0xC0000023 && dst.Length == 6);

    US_ nm; OA_ oa = { sizeof oa, NULL, &nm, 0, NULL, NULL };
    HANDLE h = NULL;
    us(&nm, L"\\??\\GLOBALROOT");
    CHECK(pNtOpenSymbolicLinkObject(&h, 1 /* SYMBOLIC_LINK_QUERY */, &oa) == 0);
    if (h) {
        WCHAR t[16]; US_ tgt = { 0, sizeof t, t }; ULONG len = 99;
        t[0] = 'x';
        CHECK(pNtQuerySymbolicLinkObject(h, &tgt, &len) == 0 && tgt.Length == 0 && len == 2 && t[0] == 0);   /* the root: "" */
        pNtClose(h);
    }
    h = NULL;
    us(&nm, L"\\??\\GLOBALROOT\\DosDevices");
    CHECK(pNtOpenSymbolicLinkObject(&h, 1, &oa) == 0);
    if (h) pNtClose(h);
    us(&nm, L"\\??\\NoSuchRoot583");
    CHECK(pNtOpenSymbolicLinkObject(&h, 1, &oa) == (NTSTATUS_)0xC0000034);

    ULONG m[8], len = 0; HANDLE proc = NULL;
    CHECK(pNtQuerySystemInformationEx(181, &proc, sizeof proc, m, sizeof m, &len) == 0 && len >= 8 && !(len & 3));
    for (ULONG i = 0; i + 1 < len / 4; i++) CHECK(!(m[i] & (1u << 19)), "entry %lu marked as a process's", i);   /* no process */
    proc = (HANDLE)(ULONG_PTR)0xdead0;
    CHECK(pNtQuerySystemInformationEx(181, &proc, sizeof proc, m, sizeof m, &len) == (NTSTATUS_)0xC0000008);

    HANDLE srv = CreateNamedPipeA("\\\\.\\pipe\\tt_conf_583", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 64, 64, 0, NULL);
    HANDLE cli = CreateFileA("\\\\.\\pipe\\tt_conf_583", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return;
    OVERLAPPED ov = { 0 }; char c = 0; DWORD n = 0;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!ReadFile(srv, NULL, 1, NULL, &ov) && GetLastError() == ERROR_NOACCESS, "%lu", GetLastError());
    PTP_IO io = CreateThreadpoolIo(srv, io_cb, NULL, NULL);
    CHECK(io != NULL);
    if (io) {
        StartThreadpoolIo(io);
        WaitForThreadpoolIoCallbacks(io, TRUE);            /* the start is cancelled: no callback is owed */
        StartThreadpoolIo(io);
        CHECK(WriteFile(cli, "x", 1, &n, NULL));
        CHECK(ReadFile(srv, &c, 1, NULL, &ov) || GetLastError() == ERROR_IO_PENDING);
        WaitForThreadpoolIoCallbacks(io, FALSE);           /* (hung: the completion was dropped for the cancelled start) */
        CHECK(io_calls == 1, "%ld", io_calls);
        StartThreadpoolIo(io);
        CancelThreadpoolIo(io);                            /* (hung: took the old skip, the start stayed counted) */
        WaitForThreadpoolIoCallbacks(io, FALSE);
        CHECK(io_calls == 1, "%ld", io_calls);
        CloseThreadpoolIo(io);
    }
    CloseHandle(ov.hEvent); CloseHandle(cli); CloseHandle(srv);
}

/* ---- review 583 fix pass ---- */

/* one session id everywhere: the PEB, ProcessIdToSessionId, ProcessSessionInformation, the token, WTS (M1) */
typedef struct { DWORD SessionId, ProcessId; WCHAR *pProcessName; void *pUserSid; } WTS_PI_;
static void check_session(DWORD want)
{
    NTFN(NTSTATUS_, NtQueryInformationProcess, HANDLE, int, void *, ULONG, ULONG *);
    DWORD v = 0xdead, len = 0;
    CHECK(*(ULONG *)(peb() + (sizeof(void *) == 8 ? 0x2c0 : 0x1d4)) == want, "PEB");
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &v) && v == want, "ProcessIdToSessionId %lu", (unsigned long)v);
    v = 0xdead;
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 24, &v, sizeof v, NULL) == 0 && v == want, "ProcessSessionInformation %lu", (unsigned long)v);
    HANDLE tok = NULL;
    v = 0xdead;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenSessionId, &v, sizeof v, &len) && v == want,
          "TokenSessionId %lu", (unsigned long)v);
    if (tok) CloseHandle(tok);
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    BOOL (WINAPI *enum_procs)(HANDLE, DWORD, DWORD, WTS_PI_ **, DWORD *) = wts ? (void *)GetProcAddress(wts, "WTSEnumerateProcessesW") : NULL;
    void (WINAPI *free_mem)(void *) = wts ? (void *)GetProcAddress(wts, "WTSFreeMemory") : NULL;
    WTS_PI_ *pi = NULL; DWORD count = 0; bool found = false;
    CHECK(enum_procs && free_mem && enum_procs(NULL, 0, 1, &pi, &count), "WTSEnumerateProcesses");
    for (DWORD i = 0; pi && i < count; i++)
        if (pi[i].ProcessId == GetCurrentProcessId()) { found = true; CHECK(pi[i].SessionId == want, "WTS %lu", (unsigned long)pi[i].SessionId); }
    CHECK(found, "own process in the WTS list");
    if (pi) free_mem(pi);
}
/* the session id of a process's token; -1 without one */
static DWORD token_session(HANDLE process)
{
    HANDLE tok = NULL;
    DWORD v = (DWORD)-1, len = 0;
    if (!OpenProcessToken(process, TOKEN_QUERY, &tok)) return v;
    if (!GetTokenInformation(tok, TokenSessionId, &v, sizeof v, &len)) v = (DWORD)-1;
    CloseHandle(tok);
    return v;
}
/* winsta.dll's process lists: TS_SYS_PROCESS_INFORMATION up to SessionId */
typedef struct {
    ULONG Next, Threads; ULONGLONG Times[6]; US_ ImageName; LONG Priority; ULONG_PTR Pid, Parent; ULONG Handles, SessionId;
} TS_PROC_;
static void check_winsta(DWORD want)
{
    HMODULE ws = LoadLibraryA("winsta.dll");
    BOOLEAN (WINAPI *enum_procs)(HANDLE, void **) = ws ? (void *)GetProcAddress(ws, "WinStationEnumerateProcesses") : NULL;
    BOOLEAN (WINAPI *all)(HANDLE, ULONG, ULONG *, void **) = ws ? (void *)GetProcAddress(ws, "WinStationGetAllProcesses") : NULL;
    BOOLEAN (WINAPI *free_mem)(void *) = ws ? (void *)GetProcAddress(ws, "WinStationFreeMemory") : NULL;
    CHECK(enum_procs && all && free_mem);
    if (!enum_procs || !all || !free_mem) return;
    TS_PROC_ *p = NULL; struct { TS_PROC_ *p; DWORD n; void *sid; } *l = NULL; ULONG n = 0;
    CHECK(enum_procs(NULL, (void **)&p) && p && p->Pid == 0 && p->SessionId == 0 && !p->ImageName.Buffer, "WinStationEnumerateProcesses: Idle first");
    const TS_PROC_ *me = NULL;   /* (after Idle and System, as on Windows) */
    for (const TS_PROC_ *e = p; e && !me; e = e->Next ? (const TS_PROC_ *)((const BYTE *)e + e->Next) : NULL) if (e->Pid == GetCurrentProcessId()) me = e;
    CHECK(me && me->SessionId == want, "WinStationEnumerateProcesses %lu", me ? (unsigned long)me->SessionId : 99);
    CHECK(all(NULL, 0, &n, (void **)&l) && l && n >= 2 && l->p->Pid == 0, "WinStationGetAllProcesses: Idle first");
    me = NULL;
    for (ULONG i = 0; l && i < n && !me; i++) if (l[i].p->Pid == GetCurrentProcessId()) me = l[i].p;
    CHECK(me && me->SessionId == want, "WinStationGetAllProcesses %lu", me ? (unsigned long)me->SessionId : 99);
    /* Idle and System run as LocalSystem (S-1-5-18) in the list and by id alike; our process as its user */
    static const BYTE system_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    BOOLEAN (WINAPI *psid)(HANDLE, DWORD, ULONGLONG, void *, DWORD *) = (void *)GetProcAddress(ws, "WinStationGetProcessSid");
    BYTE sb[64]; DWORD sl;
    int sys = l && n >= 2 && l[1].p->ImageName.Length == 12 && !memcmp(l[1].p->ImageName.Buffer, L"System", 12);
    for (int k = 0; l && k < 1 + sys; k++) {
        CHECK(l[k].n == sizeof system_sid && !memcmp(l[k].sid, system_sid, sizeof system_sid), "WinStationGetAllProcesses: pid %u's SID", k ? 4u : 0u);
        sl = sizeof sb;
        CHECK(psid && psid(NULL, k ? 4 : 0, 0, sb, &sl) && sl == sizeof system_sid && !memcmp(sb, system_sid, sizeof system_sid), "WinStationGetProcessSid(%u)", k ? 4u : 0u);
    }
    sl = 4;
    CHECK(psid && !psid(NULL, 0, 0, sb, &sl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sl == sizeof system_sid, "WinStationGetProcessSid(0) size %lu", (unsigned long)sl);
    sl = sizeof sb;
    CHECK(psid && psid(NULL, GetCurrentProcessId(), 0, sb, &sl) && sl > sizeof system_sid && memcmp(sb, system_sid, sizeof system_sid), "WinStationGetProcessSid(self)");
    if (p) free_mem(p);
    if (l) free_mem(l);
}
static PROCESS_INFORMATION spawn_self(const char *arg)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    PROCESS_INFORMATION pi = { 0 };
    STARTUPINFOA si = { sizeof si };
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s: %lu", arg, (unsigned long)GetLastError());
    return pi;
}
static void test_session(void)
{
    check_session(1);
    check_winsta(1);
    DWORD v = 0xdead;
    SetLastError(0);
    CHECK(!ProcessIdToSessionId(0x7ffffff0, &v) && GetLastError() == ERROR_INVALID_PARAMETER, "a PID nobody has: %lu", (unsigned long)GetLastError());
    CHECK(!ProcessIdToSessionId(GetCurrentProcessId(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a session-0 process (the service marker, as the SCM sets it) says 0 through every one of them */
    SetEnvironmentVariableA("TITANIA_SERVICE", "tt583");
    char arg[32];
    snprintf(arg, sizeof arg, "session0 %lu", (unsigned long)GetCurrentProcessId());
    PROCESS_INFORMATION pi = spawn_self(arg);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    if (pi.hProcess) {
        DWORD code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "session-0 child: %lu", (unsigned long)code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* a foreign Windows thread is STATUS_ACCESS_DENIED, a host thread Titania does not know STATUS_INVALID_CID (M6) */
static void test_alert_scope(void)
{
    NTFN(NTSTATUS_, NtAlertThreadByThreadId, HANDLE);
    PROCESS_INFORMATION pi = spawn_self("sleep");
    if (pi.hProcess) {
        NTSTATUS_ st = (NTSTATUS_)0xC000000B;
        for (int i = 0; i < 200 && st == (NTSTATUS_)0xC000000B; i++) { st = pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)pi.dwThreadId); if (st) Sleep(10); }   /* until the child answers for its thread */
        CHECK(st == (NTSTATUS_)0xC0000022, "another process's thread: %lx", (unsigned long)st);
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    /* 1 is the sandbox's init, a host thread that exists: no word of it, unless it is the process that started this one,
     * which is listed (topic 581) */
    HANDLE one = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 1);
    BOOL listed = !one && GetLastError() == ERROR_ACCESS_DENIED;
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)1) == (listed ? (NTSTATUS_)0xC0000022 : (NTSTATUS_)0xC000000B));
}

/* the rest of ntdll's character set (M5) */
static void test_crt_more(void)
{
    CRTFN(int, iswalnum, WCHAR);
    CRTFN(int, iswalpha, WCHAR);
    CRTFN(int, iswgraph, WCHAR);
    CRTFN(int, iswprint, WCHAR);
    CRTFN(WCHAR, towupper, WCHAR);
    CRTFN(int, _wcslwr_s, WCHAR *, size_t);
    CRTFN(int, _wcsupr_s, WCHAR *, size_t);
    CRTFN(int, _stricmp, const char *, const char *);
    CRTFN(int, _strcmpi, const char *, const char *);
    CRTFN(int, _strnicmp, const char *, const char *, size_t);
    CRTFN(int, _memicmp, const void *, const void *, size_t);
    CRTFN(char *, _strlwr, char *);
    CRTFN(char *, _strupr, char *);
    CRTFN(int, _strlwr_s, char *, size_t);
    CRTFN(int, _strupr_s, char *, size_t);
    CHECK(!piswalnum(0x391) && !piswalpha(0x391) && !piswgraph(0x391) && !piswprint(0x391));   /* one table: nothing beyond Latin-1 */
    CHECK(piswalnum('7') && piswalnum(0xe9) && !piswalnum(' ') && piswgraph('!') && !piswgraph(' ') && piswprint(' ') && piswprint('\t'));   /* a tab is a blank in the wide table */
    CHECK(ptowupper(0xe9) == 0xc9 && ptowupper(0x3b1) == 0x391 && ptowupper('a') == 'A' && ptowupper(0xd800) == 0xd800);
    WCHAR w[8] = L"aBc\xe9";
    CHECK(p_wcsupr_s(w, 8) == 0 && !wcscmp(w, L"ABC\xe9") && p_wcslwr_s(w, 8) == 0 && !wcscmp(w, L"abc\xe9"));   /* ASCII only */
    CHECK(p_wcsupr_s(NULL, 8) == 22 && p_wcslwr_s(NULL, 8) == 22);
    WCHAR w0[] = L"aB", w1[] = L"aB";
    char a0[] = "aB", a1[] = "aB";
    CHECK(p_wcsupr_s(w0, 0) == 22 && p_wcslwr_s(w1, 0) == 22 && p_strupr_s(a0, 0) == 22 && p_strlwr_s(a1, 0) == 22 && !w0[0] && !w1[0] && !a0[0] && !a1[0]);   /* size 0: emptied */
    CHECK(p_wcsupr_s(w, 4) == 22 && !w[0]);   /* no terminator within the size: emptied, EINVAL */
    char a[8] = "aB\xe9z";
    CHECK(p_strupr(a) == a && !strcmp(a, "AB\xe9Z") && p_strlwr(a) == a && !strcmp(a, "ab\xe9z"));
    CHECK(p_strupr_s(a, 8) == 0 && !strcmp(a, "AB\xe9Z") && p_strlwr_s(a, 5) == 0 && p_strlwr_s(a, 4) == 22 && !a[0] && p_strupr_s(NULL, 1) == 22);
    CHECK(p_stricmp("abC", "ABc") == 0 && p_strcmpi("abc", "ABD") < 0 && p_stricmp("b", "A") > 0);
    CHECK(p_stricmp("\xe9", "\xc9") != 0, "no locale: Latin-1 letters do not fold");
    CHECK(p_strnicmp("abX", "ABy", 2) == 0 && p_strnicmp("abX", "ABy", 3) < 0 && p_strnicmp("a", "b", 0) == 0);
    CHECK(p_strnicmp("a", "c", 1) == (sizeof(void *) == 8 ? -2 : -1), "%d", p_strnicmp("a", "c", 1));   /* the difference on 64-bit, the sign on 32-bit */
    CHECK(p_memicmp("aB\0c", "Ab\0C", 4) == 0 && p_memicmp("a", "c", 1) == -2 && p_memicmp("x", "y", 0) == 0);
}

/* NtQueryDirectoryFile lists in RtlCompareUnicodeString(ci) order: upcased UTF-16 units (M4) */
static void test_dir_order(void)
{
    NTFN(NTSTATUS_, NtQueryDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, BOOLEAN, US_ *, BOOLEAN);
    NTFN(LONG, RtlCompareUnicodeString, const US_ *, const US_ *, BOOLEAN);
    static const WCHAR *const names[] = { L"a_b", L"aB", L"aa", L"A_", L"_x", L"Zz", L"zA", L"\xe9" L"1", L"\xc9" L"0", L"b-1", L"B.0", L"a" };
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    wcscat(dir, L"tt583_order");
    CreateDirectoryW(dir, NULL);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        swprintf(path, MAX_PATH, L"%ls\\%ls", dir, names[i]);
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create %ls", names[i]);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    HANDLE d = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(d != INVALID_HANDLE_VALUE);
    if (d != INVALID_HANDLE_VALUE) {
        static BYTE buf[8192];
        IOSB_ io = { 0 };
        CHECK(pNtQueryDirectoryFile(d, NULL, NULL, NULL, &io, buf, sizeof buf, 12 /* FileNamesInformation */, FALSE, NULL, TRUE) == 0);
        struct { ULONG next, index, len; WCHAR name[1]; } *e = (void *)buf;
        US_ prev = { 0 }; int seen = 0;
        for (;;) {
            US_ cur = { (USHORT)e->len, (USHORT)e->len, e->name };
            bool dots = (e->len == 2 || (e->len == 4 && e->name[1] == '.')) && e->name[0] == '.';
            if (!dots) {
                if (prev.Buffer) CHECK(pRtlCompareUnicodeString(&prev, &cur, TRUE) < 0, "%.*ls before %.*ls", prev.Length / 2, prev.Buffer, cur.Length / 2, cur.Buffer);
                else CHECK(seen == 2, "\".\" and \"..\" come first");
                prev = cur;
            }
            seen++;
            if (!e->next) break;
            e = (void *)((BYTE *)e + e->next);
        }
        CHECK(seen == 2 + (int)(sizeof names / sizeof names[0]), "%d entries", seen);
        CloseHandle(d);
    }
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) { swprintf(path, MAX_PATH, L"%ls\\%ls", dir, names[i]); DeleteFileW(path); }
    RemoveDirectoryW(dir);
}

/* an object that closes itself in its callback while CloseThreadpoolCleanupGroupMembers takes it (M3: used after free) */
static LONG pool_ran;
static void CALLBACK work_closes_itself(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&pool_ran);
    CloseThreadpoolWork(work);
}
static void test_pool_group_stress(void)
{
    enum { ROUNDS = 400, WORKS = 6 };
    LONG want = 0;
    pool_ran = 0;
    for (int r = 0; r < ROUNDS; r++) {
        PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
        for (int i = 0; i < WORKS; i++) {
            PTP_WORK w = CreateThreadpoolWork(work_closes_itself, NULL, &env);
            if (!w) continue;
            SubmitThreadpoolWork(w);
            want++;
        }
        if (r & 1) SwitchToThread();   /* the callbacks at every stage of the group close */
        CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL);
        CloseThreadpoolCleanupGroup(g);
        DestroyThreadpoolEnvironment(&env);
    }
    CHECK(pool_ran == want, "%ld of %ld callbacks ran", pool_ran, want);
}

static void test_fix_misc(void)
{
    NTFN(NTSTATUS_, RtlCreateEnvironment, BOOLEAN, WCHAR **);
    NTFN(NTSTATUS_, RtlDestroyEnvironment, WCHAR *);
    NTFN(NTSTATUS_, RtlSetCurrentEnvironment, WCHAR *, WCHAR **);
    NTFN(BOOLEAN, RtlQueryUnbiasedInterruptTime, ULONGLONG *);
    NTFN(NTSTATUS_, NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
    NTFN(NTSTATUS_, RtlUnicodeStringToAnsiString, AS_ *, const US_ *, BOOLEAN);
    NTFN(NTSTATUS_, RtlUnicodeStringToOemString, AS_ *, const US_ *, BOOLEAN);

    /* RtlSetCurrentEnvironment keeps one adopted block: the one before it is freed with the next set (M2) */
    WCHAR *first = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &first) == 0 && first);
    WCHAR *old = NULL;
    if (first) CHECK(pRtlSetCurrentEnvironment(first, &old) == 0 && old);
    for (int i = 0; i < 200 && first && old; i++) {
        WCHAR *env = NULL, *prev = NULL;
        CHECK(pRtlCreateEnvironment(TRUE, &env) == 0 && env);
        if (!env) break;
        CHECK(pRtlSetCurrentEnvironment(env, &prev) == 0 && prev && env[0]);   /* env is the process's now and stays readable */
        if (prev) pRtlDestroyEnvironment(prev);
    }
    if (old) { CHECK(pRtlSetCurrentEnvironment(old, NULL) == 0); CHECK(GetEnvironmentVariableW(L"PATH", NULL, 0) > 0); }

    /* RtlQueryUnbiasedInterruptTime is the page's InterruptTime - InterruptTimeBias (B2) */
    const volatile ULONG *it = (const volatile ULONG *)(ULONG_PTR)0x7ffe0008;
    const volatile ULONGLONG *bias = (const volatile ULONGLONG *)(ULONG_PTR)0x7ffe03b0;
    int same = 0, tried = 0;
    for (; tried < 200000 && same < 100; tried++) {
        ULONGLONG a = ((ULONGLONG)it[1] << 32) | it[0], u = 0, b = *bias;
        CHECK(pRtlQueryUnbiasedInterruptTime(&u));
        ULONGLONG c = ((ULONGLONG)it[1] << 32) | it[0];
        if (a != c || it[1] != it[2]) continue;   /* a tick in between */
        same++;
        if (u != a - b) { CHECK(u == a - b, "unbiased %llu, page %llu", (unsigned long long)u, (unsigned long long)(a - b)); break; }
    }
    CHECK(same == 100, "%d comparisons without a tick in %d tries", same, tried);
    ULONGLONG q = 0, r = 0;
    CHECK(QueryUnbiasedInterruptTime(&q) && pRtlQueryUnbiasedInterruptTime(&r) && r >= q && r - q < 10000000);
    CHECK(!pRtlQueryUnbiasedInterruptTime(NULL));

    /* the PEB's current directory: a handle of the directory, the same buffer after a change (L4, L7) */
    BYTE *pp = *(BYTE **)(peb() + (sizeof(void *) == 8 ? 0x20 : 0x10));
    US_ *cd = (US_ *)(pp + (sizeof(void *) == 8 ? 0x38 : 0x24));
    HANDLE *cdh = (HANDLE *)(cd + 1);
    WCHAR cur[MAX_PATH], tmp[MAX_PATH];
    BY_HANDLE_FILE_INFORMATION bi;
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(*cdh && GetFileInformationByHandle(*cdh, &bi) && (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), "CurrentDirectory.Handle %p", *cdh);
    CHECK(VirtualQuery(cd->Buffer, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && (mbi.Protect & PAGE_READWRITE), "DosPath is program memory");
    if (GetCurrentDirectoryW(MAX_PATH, cur) && GetTempPathW(MAX_PATH, tmp)) {
        WCHAR *buf = cd->Buffer;
        CHECK(SetCurrentDirectoryW(tmp) && cd->Buffer == buf && *cdh && GetFileInformationByHandle(*cdh, &bi) && (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
        SetCurrentDirectoryW(cur);
    }

    /* window stations and desktops answer ObjectBasicInformation too (L10) */
    ULONG basic[14] = { 0 }, len = 0;
    CHECK(pNtQueryObject(GetProcessWindowStation(), 0, basic, 56, &len) == 0 && basic[1] && basic[3], "winsta basic: access %lx", (unsigned long)basic[1]);
    CHECK(pNtQueryObject(GetThreadDesktop(GetCurrentThreadId()), 0, basic, 56, &len) == 0 && basic[1]);
    CHECK(pNtQueryObject(GetProcessWindowStation(), 0, basic, 8, &len) == (NTSTATUS_)0xC0000004);

    /* a failing conversion leaves Length alone (L12); the Oem sibling truncates the same way (B4) */
    US_ src; us(&src, L"abcdef");
    AS_ dst = { 77, 4, NULL };
    CHECK(pRtlUnicodeStringToAnsiString(&dst, &src, FALSE) == (NTSTATUS_)0xC0000005 && dst.Length == 77, "Length %u", dst.Length);
    char small[4] = "zzz";
    AS_ od = { 77, 4, small };
    CHECK(pRtlUnicodeStringToOemString(&od, &src, FALSE) == (NTSTATUS_)0x80000005 && od.Length == 3 && !memcmp(small, "abc", 4));
    AS_ ad = { 77, 4, small };
    memcpy(small, "zzz", 4);
    CHECK(pRtlUnicodeStringToAnsiString(&ad, &src, FALSE) == (NTSTATUS_)0x80000005 && ad.Length == 3 && !memcmp(small, "abc", 4));

    /* no buffer: WriteFile ERROR_INVALID_USER_BUFFER, the Ex calls as their plain ones; zero bytes still succeed (L16) */
    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH, path); wcscat(path, L"tt583_nullbuf.bin");
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD n = 77; OVERLAPPED ov = { 0 };
        SetLastError(0);
        CHECK(!WriteFile(f, NULL, 4, &n, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER && n == 0, "WriteFile: %lu", (unsigned long)GetLastError());
        CHECK(WriteFile(f, NULL, 0, &n, NULL) && n == 0);
        SetLastError(0);
        CHECK(!WriteFileEx(f, NULL, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)1) && GetLastError() == ERROR_INVALID_USER_BUFFER, "WriteFileEx: %lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!ReadFileEx(f, NULL, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(ULONG_PTR)1) && GetLastError() == ERROR_NOACCESS, "ReadFileEx: %lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!WriteFile(INVALID_HANDLE_VALUE, NULL, 4, &n, NULL) && GetLastError() == ERROR_INVALID_HANDLE);   /* the handle is checked first */
        CloseHandle(f);
    }

    /* kernel32's barrier entry is ntdll's: a NULL barrier is FALSE, no write through it (L17) */
    CHECK(!EnterSynchronizationBarrier(NULL, 0));
}

static DWORD session0_child(DWORD parent)
{
    check_session(0);
    check_winsta(0);
    /* a service's view of another process's token agrees with ProcessIdToSessionId: the console session (bug: its own 0) */
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parent), me = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    DWORD s = 99;
    CHECK(ProcessIdToSessionId(parent, &s) && s == 1 && p && token_session(p) == 1, "parent's token: session %lu", (unsigned long)token_session(p));
    CHECK(me && token_session(me) == 0 && token_session(GetCurrentProcess()) == 0);
    if (p) CloseHandle(p);
    if (me) CloseHandle(me);
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    nt = GetModuleHandleA("ntdll.dll");
    if (argc > 1 && !strcmp(argv[1], "session0")) return (int)session0_child(argc > 2 ? strtoul(argv[2], NULL, 10) : 0);
    if (argc > 1 && !strcmp(argv[1], "sleep")) { Sleep(30000); return 0; }
    test_crt();
    test_strings();
    test_peb();
    test_env();
    test_upcase();
    test_object_names();
    test_alert();
    test_port_close();
    test_threadpool();
    test_terminate_port();
    test_dir_notify();
    test_misc();
    test_session();
    test_alert_scope();
    test_crt_more();
    test_dir_order();
    test_pool_group_stress();
    test_fix_misc();
    if (fails) { printf("NTDLL_CONF_583 FAILED (%d failures)\n", fails); return 1; }
    printf("NTDLL_CONF_583 OK\n");
    return 0;
}
