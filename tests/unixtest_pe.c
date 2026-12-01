/* The PE half of a Wine-style split DLL (x86_64-windows/unixtest.dll + x86_64-unix/unixtest.so): it
 * performs winecrt0's __wine_init_unix_call exactly like Proton's lsteamclient.dll and calls into the
 * Linux side. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef NTSTATUS (WINAPI *dispatcher_t)(UINT64, unsigned, void *);
extern IMAGE_DOS_HEADER __ImageBase;

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL unixtest.dll line %d: %s\n", __LINE__, #c); fails++; } } while (0)

struct add_params { int a, b, sum; };
struct host_params {
    void *teb; NTSTATUS close_status; unsigned wide_len; WCHAR wide[16]; int narrow_len, strict_len; WCHAR nt_path[260];
    NTSTATUS unix_status; char unix_path[512]; NTSTATUS dos_status; WCHAR dos[260]; NTSTATUS cb_status, cb_plain_status;
    UINT32 cb_len; char cb_data[16]; int dbg_ok;
};
struct thread_params { void *teb; NTSTATUS close_status; };

static NTSTATUS WINAPI cb_plain(void *args, ULONG len) { (void)args; (void)len; return 0x1234; }
static NTSTATUS WINAPI cb_ping(void *args, ULONG len)
{
    NTSTATUS (WINAPI *ret)(void *, ULONG, NTSTATUS) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCallbackReturn");
    char reply[5] = "pong";
    /* review 88 L6: a callback that returns from inside an SEH frame (__try): the frame on its stack stays linked in
     * TEB.ExceptionList unless KeUserModeCallback restores the chain */
    struct { void *prev, *handler; } frame;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    frame.prev = tib->ExceptionList; frame.handler = (void *)cb_plain;
    tib->ExceptionList = (void *)&frame;
    if (len == 5 && !memcmp(args, "ping", 5)) ret(reply, 5, 0x77);   /* does not return */
    return 0x66;
}

__declspec(dllexport) int run_unix_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *LdrGetDllHandle)(const WCHAR *, ULONG *, const USTR *, HMODULE *) = (void *)GetProcAddress(nt, "LdrGetDllHandle");
    void *(WINAPI *RtlFindExportedRoutineByName)(HMODULE, const char *) = (void *)GetProcAddress(nt, "RtlFindExportedRoutineByName");
    NTSTATUS (WINAPI *NtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    CHECK(LdrGetDllHandle && RtlFindExportedRoutineByName && NtQueryVirtualMemory);
    if (fails) return fails;

    /* winecrt0: the dispatcher from ntdll's data export, the handle from NtQueryVirtualMemory */
    USTR name = { 18, 20, (WCHAR *)L"ntdll.dll" };
    HMODULE ntdll = NULL;
    CHECK(LdrGetDllHandle(NULL, NULL, &name, &ntdll) == 0 && ntdll == nt);
    void **pdisp = RtlFindExportedRoutineByName(ntdll, "__wine_unix_call_dispatcher");
    CHECK(pdisp && *pdisp);
    if (!pdisp) return fails;
    dispatcher_t dispatch = (dispatcher_t)*pdisp;
    UINT64 handle = 0; SIZE_T got = 0;
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &__ImageBase, 1000, &handle, 4, &got) == (NTSTATUS)0xC0000004);   /* too small */
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &__ImageBase, 1000, &handle, sizeof handle, &got) == 0 && handle && got == 8);
    if (!handle) return fails;
    CHECK(dispatch(0, 0, NULL) == (NTSTATUS)0xC0000135);                                   /* no library */

    /* a plain call */
    struct add_params ap = { 40, 2, 0 };
    CHECK(dispatch(handle, 0, &ap) == 0 && ap.sum == 42);
    NTSTATUS (WINAPI *wine_unix_call)(UINT64, unsigned, void *) = (void *)GetProcAddress(nt, "__wine_unix_call");
    ap.sum = 0;
    CHECK(wine_unix_call && wine_unix_call(handle, 0, &ap) == 0 && ap.sum == 42);

    /* the host functions, and a callback into PE code through PEB->KernelCallbackTable */
#ifdef _WIN64
    void **peb_table = (void **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x60) + 0x58);   /* TEB.ProcessEnvironmentBlock, PEB.KernelCallbackTable */
#else
    void **peb_table = (void **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x30) + 0x2C);
#endif
    void *saved = *peb_table;
    static void *table[2] = { (void *)cb_ping, (void *)cb_plain };
    *peb_table = table;
    static struct host_params hp;
    WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd);
    swprintf(hp.nt_path, 260, L"\\??\\%ls", cwd);
    void *seh = ((NT_TIB *)NtCurrentTeb())->ExceptionList;
    CHECK(dispatch(handle, 1, &hp) == 0);
    CHECK(((NT_TIB *)NtCurrentTeb())->ExceptionList == seh);   /* L6: the callback's SEH frame is not left linked */
    *peb_table = saved;
    CHECK(hp.teb == NtCurrentTeb());
    CHECK(hp.close_status == (NTSTATUS)0xC0000008);                                       /* STATUS_INVALID_HANDLE from Titania's NtClose */
    CHECK(hp.wide_len == 5 && hp.wide[1] == 0xE9 && hp.narrow_len == 6 && hp.strict_len == -1);
    CHECK(hp.unix_status == 0 && hp.unix_path[0] == '/');
    CHECK(hp.dos_status == 0 && !wcsncmp(hp.dos, L"\\??\\", 4) && !_wcsicmp(hp.dos + 4, cwd));
    CHECK(hp.cb_status == 0x77 && hp.cb_len == 5 && !strcmp(hp.cb_data, "pong"));
    CHECK(hp.cb_plain_status == 0x1234);
    CHECK(hp.dbg_ok);

    /* a Linux thread of the library calling host functions */
    struct thread_params tp = { 0 };
    CHECK(dispatch(handle, 2, &tp) == 0 && tp.teb && tp.teb != NtCurrentTeb() && tp.close_status == (NTSTATUS)0xC0000008);

    /* by name; unloading */
    UINT64 res[2] = { 0, 0 };
    USTR so = { 22, 24, (WCHAR *)L"unixtest.so" }, missing = { 20, 22, (WCHAR *)L"nothere.so" }, bad = { 14, 16, (WCHAR *)L"../x.so" };
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &missing, 1002, res, sizeof res, NULL) == (NTSTATUS)0xC0000135);
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &bad, 1002, res, sizeof res, NULL) == (NTSTATUS)0xC000000D);
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &so, 1002, res, sizeof res, NULL) == 0 && res[0] && res[1] == handle);
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &res[0], 1004, NULL, 0, NULL) == 0);
    UINT64 junk = 12345;
    CHECK(NtQueryVirtualMemory(GetCurrentProcess(), &junk, 1004, NULL, 0, NULL) == (NTSTATUS)0xC000000D);
    return fails;
}
