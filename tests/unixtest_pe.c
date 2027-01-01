/* The PE half of a Wine-style split DLL (x86_64-windows/unixtest.dll + x86_64-unix/unixtest.so): it
 * performs winecrt0's __wine_init_unix_call exactly like Proton's lsteamclient.dll and calls into the
 * Linux side. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>
#include <windows.h>
#include "stackalign.h"
#include "stack_wipe.h"
#include "test_hooks.h"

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
static DWORD WINAPI cb_thread(void *p) { return (DWORD)(ULONG_PTR)p + 1; }
static void cb_cleared(void)   /* the stack of the library's thread is cleared: the runtime and libc go on */
{
    static DWORD code;
    static HANDLE th;
    void *p = HeapAlloc(GetProcessHeap(), 0, 100000);
    CHECK(p != NULL);
    HeapFree(GetProcessHeap(), 0, p);
    th = CreateThread(NULL, 0, cb_thread, (void *)41, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 42);
    CloseHandle(th);
}
static NTSTATUS WINAPI cb_wipe(void *args, ULONG len) { (void)args; (void)len; CHECK(wipe_around(cb_cleared)); return 0x2345; }
static HRESULT (WINAPI *co_type)(int *, int *);
static NTSTATUS WINAPI cb_com(void *args, ULONG len)
{
    HRESULT (WINAPI *init)(void *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("ole32.dll"), "CoInitializeEx");
    int type = -1, how = -1;
    (void)args; (void)len;
    return init(NULL, 0 /* COINIT_MULTITHREADED */) == S_OK && co_type(&type, &how) == S_OK && type == 1 /* APTTYPE_MTA */ ? 0x3456 : 0x3457;
}
/* enters an STA and keeps the thread's context object */
static IUnknown *sta_ctx;
static NTSTATUS WINAPI cb_sta(void *args, ULONG len)
{
    static const GUID iid = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };   /* IUnknown */
    HMODULE ole = GetModuleHandleA("ole32.dll");
    HRESULT (WINAPI *init)(void *, DWORD) = (void *)GetProcAddress(ole, "CoInitializeEx");
    HRESULT (WINAPI *context)(const GUID *, void **) = (void *)GetProcAddress(ole, "CoGetObjectContext");
    (void)args; (void)len;
    return init(NULL, 2 /* COINIT_APARTMENTTHREADED */) == S_OK && context(&iid, (void **)&sta_ctx) == S_OK && sta_ctx ? 0x4567 : 0x4568;
}
/* a callback that does not return: a longjmp, which unwinds, or one nobody reports. NtCallbackReturn after it has no
 * callback to end (bug: it went to the frame of the one that was left) */
static jmp_buf jump_buf;
static void *jump_quiet_buf[5];
static int jump_quiet;
static NTSTATUS WINAPI cb_jump(void *args, ULONG len)
{
    (void)args; (void)len;
    if (jump_quiet) __builtin_longjmp(jump_quiet_buf, 1);
    longjmp(jump_buf, 1);
}
static NTSTATUS __attribute__((noinline)) return_after_jump(dispatcher_t dispatch, UINT64 handle, struct host_params *hp)
{
    NTSTATUS (WINAPI *ret)(void *, ULONG, NTSTATUS) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCallbackReturn");
    if (jump_quiet ? !__builtin_setjmp(jump_quiet_buf) : !setjmp(jump_buf)) { dispatch(handle, 1, hp); return 0; }
    return ret(NULL, 0, 0x55);
}
static NTSTATUS WINAPI cb_ping(void *args, ULONG len)
{
    NTSTATUS (WINAPI *ret)(void *, ULONG, NTSTATUS) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCallbackReturn");
    char reply[5] = "pong";
    if (len == 5 && !memcmp(args, "loop", 5)) ret(reply, 5, 0x77);   /* fast 420-iteration stress path */
    /* Topic 527: NtCallbackReturn must probe guest ret before memcpy/realloc (no host SIGSEGV,
     * preserving STATUS_ACCESS_VIOLATION and STATUS_GUARD_PAGE_VIOLATION while leaving callback active). */
    CHECK(ret(NULL, 16, 0x55) == (NTSTATUS)0xC0000005);
    CHECK(ret((void *)(ULONG_PTR)0x1000, 16, 0x55) == (NTSTATUS)0xC0000005);
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gp != NULL);
    if (gp) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(ret(gp, 16, 0x55) == (NTSTATUS)0x80000001);   /* STATUS_GUARD_PAGE_VIOLATION */
        /* Cross-page straddle into PAGE_GUARD page 2 */
        CHECK(VirtualProtect(gp + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(ret(gp + 4092, 8, 0x55) == (NTSTATUS)0x80000001);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
    /* review 88 L6: a callback that returns from inside an SEH frame (__try): the frame on its stack stays linked in
     * TEB.ExceptionList unless KeUserModeCallback restores the chain */
    struct { void *prev, *handler; } frame;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    frame.prev = tib->ExceptionList; frame.handler = (void *)cb_plain;
    tib->ExceptionList = (void *)&frame;
    if (len == 5 && !memcmp(args, "ping", 5)) ret(reply, 5, 0x77);   /* does not return */
    return 0x66;
}
static dispatcher_t g_kcb_inner_disp;
#ifdef _WIN64
__attribute__((sysv_abi, noinline))
static NTSTATUS kcb_inner_ucall_ret(void *arg)
{
    NTSTATUS (WINAPI *ret)(void *, ULONG, NTSTATUS) = (void *)arg;
    char reply[4] = "inn";
    ret(reply, 4, 0x78);   /* NtCallbackReturn from inside an inner unixcall on SYSSTACK */
    return 0;
}
#endif
static NTSTATUS WINAPI cb_inner_ucall(void *args, ULONG len)
{
    (void)args; (void)len;
    NTSTATUS (WINAPI *ret)(void *, ULONG, NTSTATUS) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCallbackReturn");
#ifdef _WIN64
    if (g_kcb_inner_disp) {
        typedef NTSTATUS (__attribute__((sysv_abi)) *fn_t)(void *);
        fn_t tbl[1] = { kcb_inner_ucall_ret };
        g_kcb_inner_disp((UINT64)(uintptr_t)tbl, 0, (void *)ret);
    }
#endif
    char reply[4] = "inn";
    ret(reply, 4, 0x78);
    return 0x67;
}

#ifdef _WIN64
static LONG CALLBACK av_skip(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xC0000005) return EXCEPTION_CONTINUE_SEARCH;
    ep->ContextRecord->Rip += 8;
    ep->ContextRecord->Rax = 7;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#endif
#ifdef _WIN64
static LONG CALLBACK int3_skip(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* raises int3 all the time, for the library's signals (unixtest_unix.c sig_call, 12) */
struct int3_run { dispatcher_t dispatch; UINT64 handle; volatile LONG ready, stop; };
static DWORD WINAPI int3_thread(void *arg)
{
    struct int3_run *r = arg;
    struct { int mode, ok, stray; } sp = { 13, 0, 0 };
    r->ready = r->dispatch(r->handle, 6, &sp) == 0 && sp.ok == 1 ? 1 : -1;
    while (!r->stop) __asm__ volatile("int3");
    return 0;
}
/* one way out of the library's system call (unixtest_unix.c ctx_call), then the program's own system call */
struct ctx_run { dispatcher_t dispatch; UINT64 handle; unsigned char *code; char *low; LONG (WINAPI *region)(int, DWORD); int m; };
static DWORD WINAPI ctx_path(void *arg)
{
    struct ctx_run *c = arg;
    int m = c->m;
    LONG depth = c->region && c->region(2, 0) >= 0 ? c->region(43, 0) : -1;   /* (mode 4 leaves one) */
    struct { int mode, ok; char *buf; } cp = { m, 0, c->low };
    NTSTATUS d = c->dispatch(c->handle, 5, &cp);
    if (d != 0 || cp.ok != 1) printf("context path %d: dispatch %#lx ok %d\n", m, (unsigned long)d, cp.ok);
    CHECK(d == 0 && cp.ok == 1);
    NTSTATUS r = ((NTSTATUS (WINAPI *)(void))c->code)();
    if (r != 0 && r != 0x40000024) { printf("context path %d: the program's system call returned %#lx\n", m, (unsigned long)r); CHECK(0); }
    if (depth >= 0 && m != 4) CHECK(c->region(43, 0) == depth);
    return 0;
}
#endif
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
    /* topic 268: every lookup gives the variable itself, also under TITANIA_RELAY=1 (bug: a relay trampoline in its place,
     * whose code bytes read as a non-canonical pointer: winecrt0's jmp through it faulted) */
    typedef struct { USHORT Length, MaximumLength; const char *Buffer; } ASTR;
    NTSTATUS (WINAPI *LdrGetProcedureAddress)(HMODULE, const ASTR *, ULONG, void **) = (void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    static const char dname[] = "__wine_unix_call_dispatcher";
    ASTR an = { sizeof dname - 1, sizeof dname, dname };
    void *lp = NULL;
    CHECK(GetProcAddress(ntdll, dname) == (FARPROC)pdisp);
    CHECK(LdrGetProcedureAddress && LdrGetProcedureAddress(ntdll, &an, 0, &lp) == 0 && lp == pdisp);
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
    OutputDebugStringA("unixtest: relay probe");   /* TITANIA_DEBUG=1 TITANIA_RELAY=1: the ring shows the code export relayed */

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
    /* its stack, as the TEB names it, is the program's to clear (bug: libc's data for the thread lay in it) */
    struct { int apart; NTSTATUS cb_status; } st = { 0 };
    static void *stack_table[4] = { (void *)cb_ping, (void *)cb_plain, (void *)cb_wipe, (void *)cb_com };
    *peb_table = stack_table;
    CHECK(dispatch(handle, 10, &st) == 0);
    if (st.apart != 1 || st.cb_status != 0x2345) printf("stack of a host thread: apart %d, callback %#lx\n", st.apart, (unsigned long)st.cb_status);
    CHECK(st.apart == 1 && st.cb_status == 0x2345);
    /* its COM apartment goes with it (NEWB-9; bug: the process kept its MTA for good) */
    {
        int type = -1, how = -1;
        NTSTATUS com = 0;
        co_type = (void *)GetProcAddress(LoadLibraryA("ole32.dll"), "CoGetApartmentType");
        CHECK(co_type(&type, &how) == (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */);
        CHECK(dispatch(handle, 11, &com) == 0 && com == 0x3456);
        CHECK(co_type(&type, &how) == (HRESULT)0x800401F0);
        /* an STA: the thread gives its context object back once, the program's reference stays (TER-1; bug: twice, and it was freed) */
        stack_table[3] = (void *)cb_sta;
        CHECK(dispatch(handle, 11, &com) == 0 && com == 0x4567);
        if (sta_ctx) {
            ULONG more = sta_ctx->lpVtbl->AddRef(sta_ctx), less = sta_ctx->lpVtbl->Release(sta_ctx);
            if (more != 2 || less != 1) printf("context object of a thread that ended in an STA: AddRef %lu, Release %lu\n", more, less);
            CHECK(more == 2 && less == 1);
            CHECK(sta_ctx->lpVtbl->Release(sta_ctx) == 0);
        }
    }
    static void *jump_table[2] = { (void *)cb_jump, (void *)cb_plain };
    for (jump_quiet = 0; jump_quiet < 2; jump_quiet++) {
        *peb_table = jump_table;
        NTSTATUS r = return_after_jump(dispatch, handle, &hp);
        if (r != (NTSTATUS)0xC0000258) printf("NtCallbackReturn after jump %d: %#lx\n", jump_quiet, (unsigned long)r);
        CHECK(r == (NTSTATUS)0xC0000258);   /* STATUS_NO_CALLBACK_ACTIVE */
        *peb_table = table;
        memset(hp.cb_data, 0, sizeof hp.cb_data);
        CHECK(dispatch(handle, 1, &hp) == 0 && hp.cb_status == 0x77 && !strcmp(hp.cb_data, "pong"));   /* the next one returns as ever */
    }
    /* Pass 28 review #2: 420x KeUserModeCallback -> NtCallbackReturn + 32x inner-unixcall NtCallbackReturn unwind */
    {
        static void *stress_table[2] = { (void *)cb_ping, (void *)cb_inner_ucall };
        struct { int iters, inner_iters, ok; } ks = { 420, 32, 0 };
        g_kcb_inner_disp = dispatch;
        *peb_table = stress_table;
        CHECK(dispatch(handle, 12, &ks) == 0 && ks.ok == 1);
        *peb_table = table;
    }
    *peb_table = saved;

    /* a host signal handler that leaves the library's own blocking system call by siglongjmp, and one that longjmps
     * inside itself (bug: the selector stayed at ALLOW after the first, and the program's next system call ran as a
     * Linux one; the second gave up the slot of the call it sat on and the read went on at a wild address) */
    struct { int left, inner_read; } jp = { 0, 0 };
    CHECK(dispatch(handle, 3, &jp) == 0 && jp.left == 1 && jp.inner_read == 1);

    /* no libstdc++ in the global symbol scope once the runtime has loaded what it loads on demand (Vulkan, ICU,
     * audio), and a library with its own static libstdc++ that exports __once_proxy runs std::call_once (bug: the
     * host libstdc++ was global, its __once_proxy ran in place of the library's own and called address 0: EOS Easy
     * Anti-Cheat's module, BattleBit Remastered died at DXVK's start) */
    {
        HMODULE vk = LoadLibraryA("vulkan-1.dll");
        int (__stdcall *enum_version)(unsigned *) = vk ? (void *)GetProcAddress(vk, "vkEnumerateInstanceVersion") : NULL;
        unsigned version = 0;
        if (enum_version) enum_version(&version);
        HMODULE icu = LoadLibraryA("icu.dll");
        int (__cdecl *to_upper)(int) = icu ? (void *)GetProcAddress(icu, "u_toupper") : NULL;
        CHECK(to_upper && to_upper('a') == 'A');   /* the host ICU, loaded now */
        HMODULE ole = LoadLibraryA("ole32.dll");
        HRESULT (WINAPI *co_init)(void *, DWORD) = ole ? (void *)GetProcAddress(ole, "CoInitializeEx") : NULL;
        HRESULT (WINAPI *co_create)(const GUID *, void *, DWORD, const GUID *, void **) = ole ? (void *)GetProcAddress(ole, "CoCreateInstance") : NULL;
        static const GUID clsid_enum = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
        static const GUID iid_enum = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
        void **en = NULL, **dev = NULL;
        CHECK(co_init && co_create && co_init(NULL, 0) >= 0);
        if (co_create && co_create(&clsid_enum, NULL, 1 /* CLSCTX_INPROC_SERVER */, &iid_enum, (void **)&en) >= 0 && en) {
            HRESULT (WINAPI *get_default)(void *, int, int, void ***) = ((void **)*en)[4];   /* GetDefaultAudioEndpoint */
            if (get_default(en, 0, 0, &dev) >= 0 && dev) ((ULONG (WINAPI *)(void *))((void **)*dev)[2])(dev);
            ((ULONG (WINAPI *)(void *))((void **)*en)[2])(en);
        }
        struct { int once; char global[64]; } sp7 = { 0, "" };
        CHECK(dispatch(handle, 7, &sp7) == 0 && sp7.once == 42);
        if (sp7.global[0]) printf("libstdc++ in the global scope: %s\n", sp7.global);
        CHECK(!sp7.global[0]);
    }
    /* topic 253 / 524: the host function gets its ABI's stack alignment (and passes aligned SSE movaps) whatever
     * the caller's stack alignment (x86: any esp mod 16), via both *__wine_unix_call_dispatcher and __wine_unix_call */
    for (int which = 0; which < 2; which++) {
        dispatcher_t entry = which == 0 ? dispatch : wine_unix_call;
        if (!entry) continue;
        for (unsigned mod = 0; mod < 16; mod += 4) {
            struct { unsigned entry_sp; int fork_status; int sse_ok; char text[16]; } ap8 = { 99, -2, 0, "" };
#ifdef _WIN64
            if (mod != 8) continue;
            NTSTATUS r8 = entry(handle, 8, &ap8);
#else
            const uintptr_t a8[] = { (uint32_t)handle, (uint32_t)(handle >> 32), 8, (uintptr_t)&ap8 };
            NTSTATUS r8 = (NTSTATUS)call_at_sp((const void *)entry, mod, 4, a8);
#endif
            if (r8 || ap8.entry_sp != (sizeof(void *) == 8 ? 8u : 12u) || ap8.fork_status != 7 || ap8.sse_ok != 1 || strcmp(ap8.text, "2.50"))
                printf("unix call (%s) entered at %u mod 16: status %#lx, host entry %u mod 16, sse %d, fork %d, \"%s\"\n",
                       which ? "__wine_unix_call" : "dispatcher", mod, (unsigned long)r8, ap8.entry_sp, ap8.sse_ok, ap8.fork_status, ap8.text);
            CHECK(r8 == 0 && ap8.entry_sp == (sizeof(void *) == 8 ? 8u : 12u) && ap8.fork_status == 7 && ap8.sse_ok == 1 && !strcmp(ap8.text, "2.50"));
        }
    }
    /* topics 270, 275: host code the program calls straight reaches fork, getaddrinfo, gmtime and localtime_r with libc's
     * alignment whatever the program's stack (i386: the executable's realign; without, CachyOS's x86-64-v3 libc crashed) */
    {
#ifdef _WIN64
        struct { int (__attribute__((sysv_abi)) *fn)(unsigned *); } fp9 = { NULL };   /* (the host's calling convention) */
#else
        struct { int (*fn)(unsigned *); } fp9 = { NULL };
#endif
        CHECK(dispatch(handle, 9, &fp9) == 0 && fp9.fn);
        for (unsigned mod = 0; fp9.fn && mod < 16; mod += 4) {
            unsigned fork_sp = 99;
#ifdef _WIN64
            if (mod != 8) continue;
            int st = fp9.fn(&fork_sp);
#else
            const uintptr_t a9[] = { (uintptr_t)&fork_sp };
            int st = (int)call_at_sp((const void *)fp9.fn, mod, 1, a9);
#endif
            int sp_ok = fork_sp == 98 /* (run without the probe: anticheat.exe) */ || fork_sp == (sizeof(void *) == 8 ? 8u : 12u);
            if (st != 7 || !sp_ok)
                printf("host fork called at %u mod 16: child %d, libc entered at %u mod 16\n", mod, st, fork_sp);
            CHECK(st == 7 && sp_ok);
        }
    }
#ifdef _WIN64
    {
        static const unsigned char yield[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x46, 0, 0, 0, 0x0F, 0x05, 0xC3 };   /* NtYieldExecution by its number */
        unsigned char *code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(code != NULL);
        if (code) {
            memcpy(code, yield, sizeof yield);
            NTSTATUS r = ((NTSTATUS (WINAPI *)(void))code)();
            CHECK(r == 0 || r == 0x40000024);   /* (Linux's 0x46, msgsnd, fails) */
            /* int 0x80 in a host JIT's memory runs as Linux's, and the program's access violations still reach it
             * (bug: it took the host-crash path, which put back the default SIGSEGV action for the process) */
            int jit_ok = 0;
            CHECK(dispatch(handle, 4, &jit_ok) == 0 && jit_ok == 1);
            static const unsigned char rd0[] = { 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0, 0xC3 };   /* mov rax, [0]; ret */
            memcpy(code, rd0, sizeof rd0);
            void *veh = AddVectoredExceptionHandler(1, av_skip);
            CHECK(((ULONG_PTR (WINAPI *)(void))code)() == 7);
            RemoveVectoredExceptionHandler(veh);
            VirtualFree(code, 0, MEM_RELEASE);
        }
        LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
        if (region && region(2, 0) >= 0) CHECK(region(43, 0) == 0);   /* no resume slot left behind */
        else CHECK(!test_hooks_on());
        /* the handler leaves by setcontext, swaps out and back (either form of the call), swaps out for good: the
         * program's next system call is still the runtime's (bug: after setcontext and swapcontext it ran as Linux's
         * msgsnd); setcontext gives the slot up, the swap out for good leaks it (the frames it left may come back); a
         * setcontext onto a stack above the thread's and back keeps it (review 185 M1: given up, then a wild jump) */
        code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (code) {
            memcpy(code, yield, sizeof yield);
            char *low = NULL;   /* the int 0x80 form's buffer: below 4 GiB */
            for (ULONG_PTR a = 0x10000000; !low && a < 0xF0000000; a += 0x1000000) low = VirtualAlloc((void *)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(low != NULL);
            for (int m = 1; m <= 5; m++) {
                struct ctx_run cr = { dispatch, handle, code, low, region, m };
                if (m < 5) ctx_path(&cr);
                else {   /* on a thread made after the stack above it (6) */
                    struct { int mode, ok; char *buf; } hp = { 6, 0, NULL };
                    CHECK(dispatch(handle, 5, &hp) == 0 && hp.ok == 1);
                    HANDLE t = CreateThread(NULL, 0, ctx_path, &cr, 0, NULL);
                    CHECK(t && WaitForSingleObject(t, 30000) == WAIT_OBJECT_0);
                    if (t) CloseHandle(t);
                }
            }
            if (low) VirtualFree(low, 0, MEM_RELEASE);
            /* a host handler that returns by sigreturn to another pc (sigaction, SA_RESETHAND, signal), one that
             * injects a call returning into the interrupted read, the old actions: the program's next system call is
             * still the runtime's (bug: Linux's msgsnd; review 185 L4) and no slot is left behind */
            for (int m = 1; m <= 5; m++) {
                LONG depth = region && region(2, 0) >= 0 ? region(43, 0) : -1;
                struct { int mode, ok, stray; } sp = { m, 0, 0 };
                NTSTATUS d = dispatch(handle, 6, &sp);
                if (d != 0 || sp.ok != 1) printf("signal path %d: dispatch %#lx ok %d\n", m, (unsigned long)d, sp.ok);
                CHECK(d == 0 && sp.ok == 1);
                NTSTATUS r = ((NTSTATUS (WINAPI *)(void))code)();
                if (r != 0 && r != 0x40000024) { printf("signal path %d: the program's system call returned %#lx\n", m, (unsigned long)r); CHECK(0); }
                /* (the slot leaked by the swap out for good above lies below: given up with it) */
                if (depth >= 0 && region(43, 0) > depth) { printf("signal path %d: depth %ld, was %ld\n", m, (long)region(43, 0), (long)depth); CHECK(0); }
            }
            /* a host library's SIGSEGV handler: the runtime's stays first (the program's access violation reaches its
             * vectored handler, never the library's), the library's own fault reaches the library's */
            struct { int mode, ok, stray; } sp = { 6, 0, 0 };
            CHECK(dispatch(handle, 6, &sp) == 0 && sp.ok == 1);
            static const unsigned char rd0[] = { 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0, 0xC3 };   /* mov rax, [0]; ret */
            memcpy(code, rd0, sizeof rd0);
            void *veh = AddVectoredExceptionHandler(1, av_skip);
            CHECK(((ULONG_PTR (WINAPI *)(void))code)() == 7);
            RemoveVectoredExceptionHandler(veh);
            sp.mode = 7;
            CHECK(dispatch(handle, 6, &sp) == 0 && sp.ok == 1 && sp.stray == 0);
            /* a SIGSYS from outside with no handler, a fault behind a stale host entry with the default recorded: the
             * process dies (a forked child); a host SIGSYS handler's mask is the kernel's; a library's own timer on the runtime's signal */
            for (int m = 8; m <= 11; m++) {
                sp.mode = m; sp.ok = 0;
                NTSTATUS d = dispatch(handle, 6, &sp);
                if (d != 0 || sp.ok != 1) printf("signal path %d: dispatch %#lx ok %d\n", m, (unsigned long)d, sp.ok);
                CHECK(d == 0 && sp.ok == 1);
            }
            struct int3_run ir = { dispatch, handle, 0, 0 };
            veh = AddVectoredExceptionHandler(1, int3_skip);
            HANDLE t = CreateThread(NULL, 0, int3_thread, &ir, 0, NULL);
            while (t && !ir.ready) Sleep(1);
            sp.mode = 12; sp.ok = 0;
            CHECK(ir.ready == 1 && dispatch(handle, 6, &sp) == 0 && sp.ok == 1);
            ir.stop = 1;
            CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
            if (t) CloseHandle(t);
            RemoveVectoredExceptionHandler(veh);
            VirtualFree(code, 0, MEM_RELEASE);
        }
    }
#endif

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
