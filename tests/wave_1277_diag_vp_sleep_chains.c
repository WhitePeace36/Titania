/* Wave 1277: TITANIA_DEBUG>=1 diagnostics upgrade regression test:
 *  1. Multiple (>2, 5 distinct) Sleep(0) caller sites followed by RW->RX VirtualProtect
 *     emits vp sleep-chain[0]..vp sleep-chain[4] with bounded BFS per sleep PC (including
 *     taken JCC branches on distinct[2..4]), without crashing.
 *  2. Deeper enumwin-chain (7 nested JCC gates -> depth 7) proves MAX_DEPTH=8 bump.
 *  3. NtSetInformationThread(ThreadNameInformation = 38) succeeds on both pseudo-handle (-2)
 *     and real worker thread handle, round-trips via NtQueryInformationThread(38), and logs
 *     "thread name tid=<tid>: <name>" under TITANIA_DEBUG=1 (zero log under TITANIA_DEBUG=0).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef NTSTATUS (WINAPI *pNtSetInformationThread_t)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef void (WINAPI *dyn_sleep_t)(DWORD);
typedef void (WINAPI *dyn_void_t)(void);

static BOOL WINAPI dummy_enum_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd;
    (void)lp;
    return FALSE;
}

static size_t write_epilog_sleep(uint8_t *dst)
{
#ifdef _WIN64
    static const uint8_t ep[5] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 }; /* add rsp, 0x28; ret */
#else
    static const uint8_t ep[3] = { 0xC2, 0x04, 0x00 };             /* ret 4 */
#endif
    memcpy(dst, ep, sizeof ep);
    return sizeof ep;
}

static size_t write_epilog_void(uint8_t *dst)
{
#ifdef _WIN64
    static const uint8_t ep[5] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 }; /* add rsp, 0x28; ret */
#else
    static const uint8_t ep[1] = { 0xC3 };                         /* ret */
#endif
    memcpy(dst, ep, sizeof ep);
    return sizeof ep;
}

static size_t write_call_sleep(uint8_t *dst, uintptr_t sleep_addr)
{
#ifdef _WIN64
    uint8_t stub[16] = {
        0x48, 0x83, 0xEC, 0x28,                     /* sub rsp, 0x28 */
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,         /* movabs rax, Sleep */
        0xFF, 0xD0                                  /* call rax */
    };
    memcpy(stub + 6, &sleep_addr, 8);
    memcpy(dst, stub, sizeof stub);
    return sizeof stub;
#else
    uint8_t stub[11] = {
        0xFF, 0x74, 0x24, 0x04,                     /* push [esp+4] */
        0xB8, 0, 0, 0, 0,                           /* mov eax, Sleep */
        0xFF, 0xD0                                  /* call eax */
    };
    memcpy(stub + 5, &sleep_addr, 4);
    memcpy(dst, stub, sizeof stub);
    return sizeof stub;
#endif
}

static DWORD WINAPI named_worker_proc(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 10000);
    return 0;
}

static int check_thread_name(pNtQueryInformationThread_t pNtQIT, HANDLE h, const wchar_t *expect)
{
    unsigned char buf[256];
    memset(buf, 0, sizeof buf);
    ULONG ret = 0;
    NTSTATUS st = pNtQIT(h, 38, buf, sizeof buf, &ret);
    if (st != 0) return 0;
    MY_UNICODE_STRING *us = (MY_UNICODE_STRING *)buf;
    size_t elen = wcslen(expect) * sizeof(wchar_t);
    if (us->Length != elen || !us->Buffer) return 0;
    return memcmp(us->Buffer, expect, elen) == 0;
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    if (!ntdll || !k32 || !u32) { printf("FAIL: module handle\n"); return 1; }

    pNtSetInformationThread_t pNtSIT = (pNtSetInformationThread_t)(void *)GetProcAddress(ntdll, "NtSetInformationThread");
    pNtQueryInformationThread_t pNtQIT = (pNtQueryInformationThread_t)(void *)GetProcAddress(ntdll, "NtQueryInformationThread");
    uintptr_t sleep_addr = (uintptr_t)(void *)GetProcAddress(k32, "Sleep");
    uintptr_t enumwin_addr = (uintptr_t)(void *)GetProcAddress(u32, "EnumWindows");
    if (!pNtSIT || !pNtQIT || !sleep_addr || !enumwin_addr) {
        printf("FAIL: GetProcAddress\n");
        return 1;
    }

    /* 1. NtSetInformationThread(ThreadNameInformation = 38) on current & worker thread */
    const wchar_t *main_name = L"Wave1277MainThread";
    MY_UNICODE_STRING us_main;
    us_main.Length = (USHORT)(wcslen(main_name) * sizeof(wchar_t));
    us_main.MaximumLength = (USHORT)(us_main.Length + sizeof(wchar_t));
    us_main.Buffer = (PWSTR)main_name;
    NTSTATUS st = pNtSIT(GetCurrentThread(), 38, &us_main, sizeof us_main);
    if (st != 0 || !check_thread_name(pNtQIT, GetCurrentThread(), main_name)) {
        printf("FAIL: main ThreadNameInformation st=0x%08lx\n", (unsigned long)st);
        return 1;
    }

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) { printf("FAIL: CreateEvent\n"); return 1; }
    DWORD wtid = 0;
    HANDLE wth = CreateThread(NULL, 0, named_worker_proc, ev, 0, &wtid);
    if (!wth) { printf("FAIL: CreateThread\n"); CloseHandle(ev); return 1; }

    const wchar_t *worker_name = L"VoiceConversionWorker";
    MY_UNICODE_STRING us_w;
    us_w.Length = (USHORT)(wcslen(worker_name) * sizeof(wchar_t));
    us_w.MaximumLength = (USHORT)(us_w.Length + sizeof(wchar_t));
    us_w.Buffer = (PWSTR)worker_name;
    st = pNtSIT(wth, 38, &us_w, sizeof us_w);
    int w_ok = (st == 0 && check_thread_name(pNtQIT, wth, worker_name));
    SetEvent(ev);
    WaitForSingleObject(wth, 10000);
    CloseHandle(wth);
    CloseHandle(ev);
    if (!w_ok) {
        printf("FAIL: worker ThreadNameInformation st=0x%08lx\n", (unsigned long)st);
        return 1;
    }

    /* 2. Build 5 distinct Sleep(0) sites + 7-deep EnumWindows JCC ladder */
    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) { printf("FAIL: VirtualAlloc\n"); return 1; }

    uint8_t *sites[5];
    for (int i = 0; i < 5; i++) {
        uint8_t *s = code_pg + 0x100 + i * 0x80;
        sites[i] = s;
        size_t cl = write_call_sleep(s, sleep_addr);
        uint8_t *body = s + cl;
        /* or eax, 1; jz +0x10 -> taken arm has nop + epilog; fall has epilog */
        body[0] = 0x83; body[1] = 0xC8; body[2] = 0x01; /* or eax, 1 */
        body[3] = 0x74; body[4] = 0x10;                 /* jz +0x10 */
        write_epilog_sleep(body + 5);
        body[5 + 0x10] = 0x90;                          /* nop */
        write_epilog_sleep(body + 5 + 0x10 + 1);
    }

    /* EnumWindows thunk at code_pg + 0x1000 followed by 7-deep JCC ladder (depth 0..7) */
    uint8_t *ew_thunk = code_pg + 0x1000;
    uint8_t *p = ew_thunk;
    uintptr_t cb_addr = (uintptr_t)(void *)dummy_enum_cb;
#ifdef _WIN64
    p[0] = 0x48; p[1] = 0x83; p[2] = 0xEC; p[3] = 0x28; p += 4;       /* sub rsp, 0x28 */
    p[0] = 0x48; p[1] = 0xB9; memcpy(p + 2, &cb_addr, 8); p += 10;    /* movabs rcx, cb */
    p[0] = 0x31; p[1] = 0xD2; p += 2;                                 /* xor edx, edx */
    p[0] = 0x48; p[1] = 0xB8; memcpy(p + 2, &enumwin_addr, 8); p += 10; /* movabs rax, EnumWindows */
    p[0] = 0xFF; p[1] = 0xD0; p += 2;                                 /* call rax */
#else
    p[0] = 0x6A; p[1] = 0x00; p += 2;                                 /* push 0 */
    p[0] = 0x68; memcpy(p + 1, &cb_addr, 4); p += 5;                  /* push cb */
    p[0] = 0xB8; memcpy(p + 1, &enumwin_addr, 4); p += 5;             /* mov eax, EnumWindows */
    p[0] = 0xFF; p[1] = 0xD0; p += 2;                                 /* call eax */
#endif
    /* Depth 0..6: each block is at stride 0x20: or eax, 1; jz next_lvl; epilog */
    for (int d = 0; d < 7; d++) {
        uint8_t *blk = (d == 0) ? p : (code_pg + 0x1040 + (d - 1) * 0x20);
        uint8_t *nxt = code_pg + 0x1040 + d * 0x20;
        blk[0] = 0x83; blk[1] = 0xC8; blk[2] = 0x01; /* or eax, 1 */
        blk[3] = 0x74;
        blk[4] = (uint8_t)(int8_t)((intptr_t)nxt - (intptr_t)(blk + 5));
        write_epilog_void(blk + 5);
    }
    /* Depth 7 target: nop; nop; epilog */
    uint8_t *lvl7 = code_pg + 0x1040 + 6 * 0x20;
    lvl7[0] = 0x90;
    lvl7[1] = 0x90;
    write_epilog_void(lvl7 + 2);

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x2000, PAGE_EXECUTE_READ, &oldp)) {
        printf("FAIL: VirtualProtect(code_pg)\n");
        return 1;
    }

    for (int i = 0; i < 5; i++)
        ((dyn_sleep_t)(void *)sites[i])(0);
    ((dyn_void_t)(void *)ew_thunk)();

    memset(target, 0x90, 0x100);
    if (!VirtualProtect(target, 0x1000, PAGE_EXECUTE_READ, &oldp)) {
        printf("FAIL: VirtualProtect(target)\n");
        return 1;
    }

    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);

    printf("TIDS %lu %lu\n", (unsigned long)GetCurrentThreadId(), (unsigned long)wtid);
#ifdef _WIN64
    printf("WAVE_1277 OK x64\n");
#else
    printf("WAVE_1277 OK i386\n");
#endif
    return 0;
}
