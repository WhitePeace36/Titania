/* Synthetic PE mock DLLs for tests/test_p3_eac_battleye_1440.c (Phase 3.3 EAC + BattlEye bridges):
 *   ROLE 1: game's own Windows DLL (native fallback when no opt-in / no runtime)
 *   ROLE 2: synthetic Proton EAC bridge PE half (uses NtQueryVirtualMemory(1000) + __wine_unix_call_dispatcher + wine_get_unix_file_name)
 *   ROLE 3: synthetic Proton BattlEye bridge PE half (uses LdrGetDllHandle + RtlFindExportedRoutineByName + NtQueryVirtualMemory(1000))
 */
#include <stdint.h>
#include <string.h>
#include <windows.h>

#if ROLE == 1
__declspec(dllexport) int WINAPI CreateGameClient(void) { return 101; }
__declspec(dllexport) int WINAPI BEClientInit(void) { return 201; }
#else
typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef NTSTATUS (WINAPI *unix_dispatch_t)(UINT64, unsigned, void *);
extern IMAGE_DOS_HEADER __ImageBase;

/* Shared 32/64-bit ABI-safe parameter struct: all uint64_t fields first (8-byte aligned on both Win32 & Linux i386). */
struct ac_bridge_args {
    uint64_t a, b, c, d, e, f;
    uint64_t result;
    uint64_t cb_out;
    uint64_t dll_unix_path;   /* pointer cast to uint64_t */
    uint32_t do_cb;
    uint32_t cb_plain_ok;
    uint32_t bad_sym_status;
    uint32_t unix_api_ok;
};

static NTSTATUS WINAPI guest_kcb_return(void *args, ULONG len)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *cb_ret)(void *, ULONG, NTSTATUS) =
        (NTSTATUS (WINAPI *)(void *, ULONG, NTSTATUS))(void *)GetProcAddress(nt, "NtCallbackReturn");
    /* Push a dummy SEH frame on the stack before NtCallbackReturn to verify KeUserModeCallback restores ExceptionList. */
    struct { void *prev, *handler; } frame;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    frame.prev = tib->ExceptionList;
    frame.handler = (void *)guest_kcb_return;
    tib->ExceptionList = (void *)&frame;
    if (cb_ret && args && len == sizeof(uint64_t)) {
        uint64_t v = 0;
        memcpy(&v, args, sizeof v);
        uint64_t reply = v ^ 0xA5A55A5A12345678ULL;
        cb_ret(&reply, (ULONG)sizeof reply, 0x00000042);
    }
    tib->ExceptionList = frame.prev;
    return (NTSTATUS)0xC0000001;
}

static NTSTATUS WINAPI guest_kcb_plain(void *args, ULONG len)
{
    (void)args;
    (void)len;
    return 0x00001337;
}

static int resolve_unixlib(unix_dispatch_t *disp_out, UINT64 *handle_out)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return -1;
#if ROLE == 3
    /* BattlEye bridge path: LdrGetDllHandle + RtlFindExportedRoutineByName("__wine_unix_call_dispatcher") */
    NTSTATUS (WINAPI *ldr_get)(const WCHAR *, ULONG *, const USTR *, HMODULE *) =
        (NTSTATUS (WINAPI *)(const WCHAR *, ULONG *, const USTR *, HMODULE *))(void *)GetProcAddress(nt, "LdrGetDllHandle");
    void *(WINAPI *find_exp)(HMODULE, const char *) =
        (void *(WINAPI *)(HMODULE, const char *))(void *)GetProcAddress(nt, "RtlFindExportedRoutineByName");
    if (!ldr_get || !find_exp) return -2;
    USTR ntdll_u = { 18, 20, (WCHAR *)L"ntdll.dll" };
    HMODULE ntdll_h = NULL;
    if (ldr_get(NULL, NULL, &ntdll_u, &ntdll_h) != 0 || ntdll_h != nt) return -3;
    void **pdisp = (void **)find_exp(ntdll_h, "__wine_unix_call_dispatcher");
    if (!pdisp || !*pdisp) return -4;
    *disp_out = (unix_dispatch_t)*pdisp;
#else
    /* EAC bridge path: GetProcAddress(ntdll, "__wine_unix_call") */
    unix_dispatch_t disp = (unix_dispatch_t)(void *)GetProcAddress(nt, "__wine_unix_call");
    if (!disp) return -2;
    *disp_out = disp;
#endif
    NTSTATUS (WINAPI *qvm)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) =
        (NTSTATUS (WINAPI *)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *))(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    if (!qvm) return -5;
    UINT64 h = 0;
    SIZE_T got = 0;
    NTSTATUS st = qvm(GetCurrentProcess(), &__ImageBase, 1000, &h, sizeof h, &got);
    if (st != 0 || !h || got != sizeof h) return -6;
    *handle_out = h;
    return 0;
}

static int run_bridge_call(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f,
                           int do_cb, uint64_t *res_out, uint64_t *cb_out,
                           uint32_t *null_slot_st, uint32_t *bad_sym_st, uint32_t *unix_api_ok,
                           uint64_t *handle_out)
{
    unix_dispatch_t disp = NULL;
    UINT64 handle = 0;
    int rc = resolve_unixlib(&disp, &handle);
    if (rc != 0) return rc;
    if (handle_out) *handle_out = handle;

    char *unix_path = NULL;
#if ROLE == 2
    char *(__cdecl *get_unix)(const WCHAR *) =
        (char *(__cdecl *)(const WCHAR *))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "wine_get_unix_file_name");
    if (!get_unix) return -7;
    WCHAR mod_path[MAX_PATH];
    if (!GetModuleFileNameW((HMODULE)&__ImageBase, mod_path, MAX_PATH)) return -8;
    unix_path = get_unix(mod_path);
    if (!unix_path) return -9;
#endif

    struct ac_bridge_args args;
    memset(&args, 0, sizeof args);
    args.a = a; args.b = b; args.c = c; args.d = d; args.e = e; args.f = f;
    args.dll_unix_path = (uint64_t)(uintptr_t)unix_path;
    args.do_cb = (uint32_t)(do_cb ? 1 : 0);

#ifdef _WIN64
    void **peb_kcb = (void **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x60) + 0x58);
#else
    void **peb_kcb = (void **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x30) + 0x2C);
#endif
    static void *kcb_table[2] = { (void *)guest_kcb_return, (void *)guest_kcb_plain };
    void *saved_kcb = *peb_kcb;
    void *saved_seh = ((NT_TIB *)NtCurrentTeb())->ExceptionList;
    if (do_cb) *peb_kcb = kcb_table;

    NTSTATUS st = disp(handle, 0, &args);

    if (do_cb) *peb_kcb = saved_kcb;
    int seh_ok = (((NT_TIB *)NtCurrentTeb())->ExceptionList == saved_seh);

    /* Slot 1: missing symbol lookup inside Linux client .so -> clean STATUS_ENTRYPOINT_NOT_FOUND */
    NTSTATUS sym_st = disp(handle, 1, &args);
    /* Slot 2: NULL slot in __wine_unix_call_funcs -> clean STATUS_NOT_IMPLEMENTED without host fault */
    NTSTATUS nul_st = disp(handle, 2, NULL);

    if (unix_path) HeapFree(GetProcessHeap(), 0, unix_path);
    if (res_out) *res_out = args.result;
    if (cb_out) *cb_out = args.cb_out;
    if (bad_sym_st) *bad_sym_st = (uint32_t)sym_st;
    if (null_slot_st) *null_slot_st = (uint32_t)nul_st;
    if (unix_api_ok) *unix_api_ok = (args.unix_api_ok && (!do_cb || (args.cb_plain_ok && seh_ok))) ? 1u : 0u;
    return st == 0 ? 0 : (int)st;
}

#if ROLE == 2
__declspec(dllexport) int WINAPI CreateGameClient(void) { return 102; }
__declspec(dllexport) int WINAPI EacBridgeRoundTrip(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f,
                                                    int do_cb, uint64_t *res_out, uint64_t *cb_out,
                                                    uint32_t *null_slot_st, uint32_t *bad_sym_st, uint32_t *unix_api_ok,
                                                    uint64_t *handle_out)
{
    return run_bridge_call(a, b, c, d, e, f, do_cb, res_out, cb_out, null_slot_st, bad_sym_st, unix_api_ok, handle_out);
}
#else
__declspec(dllexport) int WINAPI CreateGameClient(void) { return 202; }
__declspec(dllexport) int WINAPI BEClientInit(void) { return 202; }
__declspec(dllexport) int WINAPI BeBridgeRoundTrip(uint64_t seed, int do_cb, uint64_t *res_out, uint64_t *cb_out,
                                                   uint32_t *null_slot_st, uint32_t *bad_sym_st, uint32_t *unix_api_ok,
                                                   uint64_t *handle_out)
{
    return run_bridge_call(seed, 0, 0, 0, 0, 0, do_cb, res_out, cb_out, null_slot_st, bad_sym_st, unix_api_ok, handle_out);
}
#endif
#endif

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    (void)h; (void)reason; (void)r;
    return TRUE;
}
