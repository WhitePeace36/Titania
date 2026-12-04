/* Review S2 (process.exe stubpage): a DLL with an import no DLL exports, so the loader gives it an
 * unimplemented-import stub; stub_addr returns that stub (the IAT entry). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
__declspec(dllimport) DWORD __cdecl TtNoSuchExportS2(DWORD a);   /* cdecl: the 32-bit stub of an unknown function pops nothing */
__declspec(dllexport) void *stub_addr(void) { return (void *)TtNoSuchExportS2; }
__declspec(dllexport) DWORD call_stub(void) { return TtNoSuchExportS2(7); }
#ifndef _WIN64
/* review 141 M3: a stdcall import with a decorated name ("TtNoSuchStdcallS2@8", as DLLs built without a .def export
 * them): its stub must pop the 8 bytes (bug: plain `ret`, ESP 8 off in the caller) */
__declspec(dllimport) DWORD WINAPI TtNoSuchStdcallS2(DWORD a, DWORD b);
__declspec(dllexport) DWORD call_stdcall_stub(void)
{
    volatile DWORD guard = 0x5a5a5a5a;
    DWORD r = TtNoSuchStdcallS2(1, 2);
    return guard == 0x5a5a5a5a ? r : 0xbad;
}
#endif

/* Audit 2026-12-04 5.1: every stub returned 0, success for HRESULT, NTSTATUS, error-code, MMRESULT, CONFIGRET and
 * SECURITY_STATUS functions (rasapi32: callers read output parameters nobody wrote). Each stub now fails like its
 * function (src/stub_returns.inc): these builtin exports are not implemented (pick another if one gets implemented).
 * Outputs stay untouched; the last error is ERROR_CALL_NOT_IMPLEMENTED (void functions leave it alone). */
__declspec(dllimport) NTSTATUS WINAPI LsaEnumerateAccounts(HANDLE, ULONG *, void **, ULONG, ULONG *);
__declspec(dllimport) ULONG WINAPI EnumerateTraceGuids(void **, ULONG, ULONG *);
__declspec(dllimport) void WINAPI MD5Init(void *);
__declspec(dllimport) DWORD WINAPI CM_Enumerate_Classes_Ex(ULONG, GUID *, ULONG, HANDLE);
__declspec(dllimport) LONG WINAPI QuerySecurityContextToken(void *, HANDLE *);
__declspec(dllimport) DWORD WINAPI acmFormatChooseW(void *);
/* an API set (no host named): the kind every DLL exporting the name agrees on (stubpage_apiset.def) */
__declspec(dllimport) HANDLE WINAPI TtApisetMailslotW(LPCWSTR, DWORD, DWORD, SECURITY_ATTRIBUTES *);

static int stub_fails;
#define SCHECK(c) do { if (!(c)) { printf("stub_kinds:%d: %s\n", __LINE__, #c); stub_fails++; } } while (0)
static void expect(unsigned long long got, unsigned long long want, DWORD le, int line)
{
    if (got != want || GetLastError() != le) {
        printf("stub_kinds:%d: returned %#llx, last error %lu; want %#llx, %lu\n", line, got, GetLastError(), want, le);
        stub_fails++;
    }
}
#define EXPECT(call, want, le) do { SetLastError(0xdead); expect((unsigned long long)(call), want, le, __LINE__); } while (0)
__declspec(dllexport) int stub_kinds(void)
{
    BOOL b = 0x5a5a; ULONG n = 0x5a5a, ctx = 7; void *p = (void *)0x5a5a; GUID g; HANDLE h = (HANDLE)0x5a5a;
    memset(&g, 0x5a, sizeof g);
    unsigned char md5[128]; memset(md5, 0x5a, sizeof md5);
    for (int i = 0; i < 2; i++) {   /* twice: the second call (no log line) fails the same way */
        EXPECT((ULONG)ApplicationRecoveryInProgress(&b), 0x80004001 /* E_NOTIMPL */, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(b == 0x5a5a);
        EXPECT((ULONG)LsaEnumerateAccounts((HANDLE)1, &ctx, &p, 0, &n), 0xC0000002 /* STATUS_NOT_IMPLEMENTED */, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(ctx == 7 && p == (void *)0x5a5a && n == 0x5a5a);
        EXPECT(EnumerateTraceGuids(NULL, 0, &n), ERROR_CALL_NOT_IMPLEMENTED, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(n == 0x5a5a);
        EXPECT(CM_Enumerate_Classes_Ex(0, &g, 0, NULL), 0x34 /* CR_CALL_NOT_IMPLEMENTED */, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(g.Data1 == 0x5a5a5a5a);
        EXPECT((ULONG)QuerySecurityContextToken(NULL, &h), 0x80090302 /* SEC_E_UNSUPPORTED_FUNCTION */, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(h == (HANDLE)0x5a5a);
        EXPECT(acmFormatChooseW(NULL), 8 /* MMSYSERR_NOTSUPPORTED */, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT((ULONG_PTR)CreateMailslotW(L"\\\\.\\mailslot\\tt_stub", 0, 0, NULL), (ULONG_PTR)INVALID_HANDLE_VALUE, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT((ULONG_PTR)TtApisetMailslotW(L"\\\\.\\mailslot\\tt_stub", 0, 0, NULL), (ULONG_PTR)INVALID_HANDLE_VALUE, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT(AreAllAccessesGranted(1, 1), FALSE, ERROR_CALL_NOT_IMPLEMENTED);
        SetLastError(0xdead);
        MD5Init(md5);
        SCHECK(GetLastError() == 0xdead && md5[0] == 0x5a && md5[127] == 0x5a);   /* void: no last error, nothing written */
        /* a name no prototype knows: 0 (TITANIA_DEBUG says so) */
        EXPECT(TtNoSuchExportS2(7), 0, ERROR_CALL_NOT_IMPLEMENTED);
    }
#ifndef _WIN64
    /* i386: the 32-bit return in eax is the whole value (INVALID_HANDLE_VALUE's 0xFFFFFFFF), the stubs pop their arguments
     * (a wrong ESP after any call above would have crashed or failed the guard) */
    volatile DWORD guard = 0x5a5a5a5a;
    EXPECT((ULONG)LsaEnumerateAccounts((HANDLE)1, &ctx, &p, 0, &n), 0xC0000002, ERROR_CALL_NOT_IMPLEMENTED);
    SCHECK(guard == 0x5a5a5a5a);
#endif
    return stub_fails;
}
