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

/* Audit 2026-12-04 5.1: every stub returned 0, success for HRESULT, NTSTATUS, error-code, CONFIGRET and
 * SECURITY_STATUS functions (rasapi32: callers read output parameters nobody wrote; no unimplemented MMRESULT,
 * CONFIGRET or SECURITY_STATUS stub remains). Each stub now fails like its function (src/stub_returns.inc): these
 * builtin exports are not implemented (pick another if one gets implemented: titania --resolve reads "dll!name" lines
 * and prints the unimplemented ones; one with arguments needs its size in src/stub_args.inc for i386). Outputs stay untouched; the last error is ERROR_CALL_NOT_IMPLEMENTED (void
 * functions leave it alone). */
__declspec(dllimport) HRESULT WINAPI SHCreateDefClassObject(REFIID, void **, void *, DWORD *, REFIID);
__declspec(dllimport) NTSTATUS WINAPI NtWow64AllocateVirtualMemory64(HANDLE, ULONG64 *, ULONG64, ULONG64 *, ULONG, ULONG);
__declspec(dllimport) UINT __cdecl __wine_msi_call_dll_function(DWORD, const void *);
__declspec(dllimport) void WINAPI DisposeLZ32Handle(DWORD);
__declspec(dllimport) HANDLE WINAPI DosFileHandleToWin32Handle(DWORD);
__declspec(dllimport) DWORD WINAPI GetProcessDword(DWORD, LONG);
/* an API set (no host named): the kind every DLL exporting the name agrees on (stubpage_apiset.def) */
__declspec(dllimport) HANDLE WINAPI TtApisetDosHandle(DWORD);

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
    static const GUID nil_iid;
    void *hk = (void *)(ULONG_PTR)0x5a5a;
    for (int i = 0; i < 2; i++) {   /* twice: the second call (no log line) fails the same way */
        EXPECT((ULONG)SHCreateDefClassObject(&nil_iid, &hk, NULL, NULL, &nil_iid), 0x80004001 /* E_NOTIMPL */, ERROR_CALL_NOT_IMPLEMENTED);
        SCHECK(hk == (void *)(ULONG_PTR)0x5a5a);
        EXPECT((ULONG)NtWow64AllocateVirtualMemory64(NULL, NULL, 0, NULL, 0, 0), 0xC0000002 /* STATUS_NOT_IMPLEMENTED */, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT(__wine_msi_call_dll_function(0, NULL), ERROR_CALL_NOT_IMPLEMENTED, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT((ULONG_PTR)DosFileHandleToWin32Handle(3), (ULONG_PTR)INVALID_HANDLE_VALUE, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT((ULONG_PTR)TtApisetDosHandle(3), (ULONG_PTR)INVALID_HANDLE_VALUE, ERROR_CALL_NOT_IMPLEMENTED);
        EXPECT(GetProcessDword(0, 0), 0, ERROR_CALL_NOT_IMPLEMENTED);
        SetLastError(0xdead);
        DisposeLZ32Handle(1);
        SCHECK(GetLastError() == 0xdead);   /* void: no last error */
        /* a name no prototype knows: 0 (TITANIA_DEBUG says so) */
        EXPECT(TtNoSuchExportS2(7), 0, ERROR_CALL_NOT_IMPLEMENTED);
    }
#ifndef _WIN64
    /* i386: the 32-bit return in eax is the whole value (INVALID_HANDLE_VALUE's 0xFFFFFFFF), the stubs pop their arguments
     * (a wrong ESP after any call above would have crashed or failed the guard) */
    volatile DWORD guard = 0x5a5a5a5a;
    EXPECT((ULONG)NtWow64AllocateVirtualMemory64(NULL, NULL, 0, NULL, 0, 0), 0xC0000002, ERROR_CALL_NOT_IMPLEMENTED);
    SCHECK(guard == 0x5a5a5a5a);
#endif
    return stub_fails;
}
