/* Answers of the system that differed from recorded Windows 11 26100 ones (rows W19-65, W19-66, WW6-1, WW6-3 of the bug list).
 * One group per run: dr, modules, harderr, idle; log: what TITANIA_DEBUG=2 shall say;
 * break, debugger: rows WWA-2 and WWA-1 (recorded: run18 p28_sweep277, p28_sweep278, p29_*). "RUN18 CE" is the recording of the module list and of the message box,
 * "own-tests" what Windows said to the lines of the tests named there. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
static const char *cur = "-";
#define CHECKX(v, want) do { ULONG64 v_ = (ULONG64)(v), w_ = (ULONG64)(want); if (v_ != w_) { printf("FAIL line %d (%s): %s = %#llx, want %#llx\n", __LINE__, cur, #v, (unsigned long long)v_, (unsigned long long)w_); fails++; } } while (0)
#define NTF(ret, name, ...) ret (WINAPI *name)(__VA_ARGS__) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #name)
#define X64 (sizeof(void *) == 8)

/* ---- the debug registers ---- */
static volatile LONG var[4];
static CONTEXT seen;
static LONG CALLBACK dr_veh(EXCEPTION_POINTERS *ep)
{
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH;
    seen = *ep->ContextRecord;
    if (code == 0xE0001440) return EXCEPTION_CONTINUE_EXECUTION;
    DWORD old;
    VirtualProtect((void *)ep->ExceptionRecord->ExceptionInformation[1], 1, PAGE_READWRITE, &old);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void set_dr(HANDLE t, ULONG_PTR dr0, ULONG_PTR dr1, DWORD dr6, DWORD dr7)
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = dr0; c.Dr1 = dr1; c.Dr6 = dr6; c.Dr7 = dr7;
    CHECKX(SetThreadContext(t, &c), TRUE);
}
static CONTEXT get_dr(HANDLE t)
{
    CONTEXT c;
    memset(&c, 0xCC, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECKX(GetThreadContext(t, &c), TRUE);
#ifdef _WIN64
    CHECKX(c.DebugControl, 0xCCCCCCCCCCCCCCCCull);   /* left alone (own-tests wave_1276_bo4_antidebug_parity.c:49) */
    CHECKX(c.LastBranchToRip | c.LastBranchFromRip | c.LastExceptionToRip | c.LastExceptionFromRip, 0);
#endif
    return c;
}
static HANDLE go_on;
static DWORD WINAPI waiter(void *ready) { SetEvent(ready); WaitForSingleObject(go_on, INFINITE); return 0; }
static void test_dr(void)
{
    const ULONG_PTR a = (ULONG_PTR)&var[0], b = (ULONG_PTR)&var[1];
    const DWORD armed = 1 | 4 | 0x00DD0000;     /* writes of 4 bytes to a and b */
    const DWORD ran = X64 ? 0x400 : 0;          /* bit 10 (p28_sweep277 q1440.own.*, .never.*) */
    const HANDLE me = GetCurrentThread();
    NTF(LONG, NtContinue, CONTEXT *, BOOLEAN);
    NTF(LONG, NtGetContextThread, HANDLE, CONTEXT *);

    cur = "own thread, armed";
    set_dr(me, a, b, 0, armed);
    CONTEXT c = get_dr(me);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr6, 0xFFFF0FF0); CHECKX(c.Dr7, armed | ran);
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECKX(NtGetContextThread(me, &c), 0);
    CHECKX(c.Dr0, a); CHECKX(c.Dr7, armed | ran);

    cur = "own thread, set again as read";
    CHECKX(SetThreadContext(me, &c), TRUE);
    c = get_dr(me);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr7, armed | ran);

    cur = "an exception, armed";   /* its context: p28_sweep277 q1440.own.set_by_itself.*, the same as GetThreadContext */
    PVOID veh = AddVectoredExceptionHandler(1, dr_veh);
    volatile BYTE *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    memset(&seen, 0xCC, sizeof seen);
    page[0] = 1;
    CHECKX(seen.Dr0, a); CHECKX(seen.Dr1, b); CHECKX(seen.Dr6, 0xFFFF0FF0); CHECKX(seen.Dr7, armed | ran);
    CHECKX(seen.ContextFlags & 0x3F, X64 ? 0x1F : 0x3F);
#ifdef _WIN64
    cur = "CopyContext";   /* DebugControl (4A8h) stays, the four fields behind it come along (p28_sweep278 q1440.copy.*) */
    static const char *const cc_dll[] = { "kernel32.dll", "kernelbase.dll", "ntdll.dll" }, *const cc_fn[] = { "CopyContext", "CopyContext", "RtlCopyContext" };
    for (int i = 0; i < 3; i++) {
        LONG (WINAPI *copy)(CONTEXT *, DWORD, const CONTEXT *) = (void *)GetProcAddress(GetModuleHandleA(cc_dll[i]), cc_fn[i]);
        CONTEXT from, to;
        memset(&from, 0x11, sizeof from); memset(&to, 0x22, sizeof to);
        from.ContextFlags = to.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECKX(copy(&to, CONTEXT_DEBUG_REGISTERS, &from), i < 2);
        CHECKX(to.Dr0, from.Dr0); CHECKX(to.Dr7, from.Dr7); CHECKX(to.DebugControl, 0x2222222222222222ull);
        CHECKX(to.LastBranchToRip, from.LastBranchToRip); CHECKX(to.LastExceptionFromRip, from.LastExceptionFromRip);
    }
#endif
    cur = "RaiseException, armed";   /* x64: 10004F, no debug registers; x86: 1007F with them (40h: XSTATE) */
    memset(&seen, 0xCC, sizeof seen);
    RaiseException(0xE0001440, 0, 0, NULL);
    CHECKX(seen.ContextFlags & 0x3F, X64 ? 0x0F : 0x3F);
    if (!X64) { CHECKX(seen.Dr0, a); CHECKX(seen.Dr1, b); CHECKX(seen.Dr6, 0xFFFF0FF0); CHECKX(seen.Dr7, armed); }
    c = get_dr(me);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr7, armed | ran);

    cur = "own thread, local and global";   /* q1440.own.set_by_itself.armed_local_and_global_D0003, .nothing_300 */
    set_dr(me, a, 0, 0, 0xD0003);
    c = get_dr(me);
    CHECKX(c.Dr0, a); CHECKX(c.Dr6, 0xFFFF0FF0); CHECKX(c.Dr7, 0xD0001 | ran);
    if (X64) {   /* (x86: addresses, Dr6 FFFF0FF0 and Dr7 100h, as with 0: row WWA-5, still open) */
        cur = "own thread, Dr7 = 300h";
        set_dr(me, a, b, 0, 0x300);
        c = get_dr(me);
        CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr6, 0xFFFF0FF0); CHECKX(c.Dr7, 0x700);
    }

    /* nothing armed, x64: all 0 (own-tests test_wave_ap_wow64_dbg_1439.c:687, there for a thread that was stopped); x86 keeps the addresses */
    cur = "own thread, nothing armed";
    set_dr(me, a, b, 0, 0);
    c = get_dr(me);
    CHECKX(c.Dr0, X64 ? 0 : a); CHECKX(c.Dr1, X64 ? 0 : b); CHECKX(c.Dr2 | c.Dr3 | c.Dr6 | c.Dr7, 0);
    if (X64) {
        cur = "an exception, nothing armed";
        DWORD old;
        VirtualProtect((void *)page, 1, PAGE_READONLY, &old);
        memset(&seen, 0xCC, sizeof seen);
        page[0] = 2;
        CHECKX(seen.Dr0 | seen.Dr1 | seen.Dr2 | seen.Dr3 | seen.Dr6 | seen.Dr7, 0);
    }
    RemoveVectoredExceptionHandler(veh);

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    go_on = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, waiter, ready, CREATE_SUSPENDED, NULL);
    /* a thread that never ran (p28_sweep277 q1440.never.*) */
    cur = "never ran, nothing armed";
    set_dr(t, (ULONG_PTR)-0x1000, 0x12345000, 0xFFFFFFFF, 0xFC00);
    c = get_dr(t);
    CHECKX(c.Dr0, X64 ? 0 : (ULONG_PTR)-0x1000); CHECKX(c.Dr1, X64 ? 0 : 0x12345000);
    CHECKX(c.Dr6, X64 ? 0 : 0xFFFFFFFF); CHECKX(c.Dr7, X64 ? 0 : 0xFC00);
    cur = "never ran, Dr7 = 300h";   /* counts as set (never.nothing_300) */
    set_dr(t, a, b, 0, 0x300);
    c = get_dr(t);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr6, 0); CHECKX(c.Dr7, 0x300);
    cur = "never ran, local and global";
    set_dr(t, a, 0, 0, 0xD0003);
    c = get_dr(t);
    CHECKX(c.Dr0, a); CHECKX(c.Dr6, 0); CHECKX(c.Dr7, X64 ? 0xD0001 : 0xD0003);
    cur = "never ran, armed";
    set_dr(t, a, b, 0xFFFFFFFF, armed | 0xFC00);
    c = get_dr(t);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr6, X64 ? 0 : 0xFFFFFFFF); CHECKX(c.Dr7, X64 ? armed : armed | 0xFC00);   /* (no bit 10 yet: :264) */
    cur = "it has run, armed";
    ResumeThread(t);
    WaitForSingleObject(ready, INFINITE);
    SuspendThread(t);
    c = get_dr(t);
    CHECKX(c.Dr0, a); CHECKX(c.Dr1, b); CHECKX(c.Dr6, 0xFFFF0FF0); CHECKX(c.Dr7, armed | ran);
    cur = "set while it is stopped";
    set_dr(t, b, a, 0, armed);
    c = get_dr(t);
    CHECKX(c.Dr0, b); CHECKX(c.Dr1, a); CHECKX(c.Dr7, armed);   /* (test_wave_ap_wow64_dbg_1439.c:598 passes on Windows: as it was set) */
    ResumeThread(t);
    SuspendThread(t);
    c = get_dr(t);
    CHECKX(c.Dr0, b); CHECKX(c.Dr7, armed | ran);
    cur = "stopped, nothing armed";
    set_dr(t, a, b, 0, 0);
    ResumeThread(t);
    SuspendThread(t);
    c = get_dr(t);
    CHECKX(c.Dr0, X64 ? 0 : a); CHECKX(c.Dr1, X64 ? 0 : b);
    if (X64) CHECKX(c.Dr7, 0);   /* (x86 recorded: 100h, the reason is not known) */
    ResumeThread(t);
    SetEvent(go_on);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t); CloseHandle(ready); CloseHandle(go_on);

    /* the main thread of another process of this kind, made and not started: the kernel is the same */
    cur = "a new process";
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (CreateProcessW(exe, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        set_dr(pi.hThread, a, b, 0, 0);
        memset(&c, 0xCC, sizeof c);
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECKX(GetThreadContext(pi.hThread, &c), TRUE);
        CHECKX(c.Dr0, X64 ? 0 : a); CHECKX(c.Dr1, X64 ? 0 : b); CHECKX(c.Dr7, 0);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else CHECKX(0, GetLastError());

    /* the debug registers alone, with this architecture's bit, the other one's and none: applied, and NtContinue comes back
     * (p28_sweep277 q1440.handler.NtContinue.*, .SetThreadContext.*; there 0 on x64 and 1 on x86) */
    for (int i = 0; i < 6; i++) {
        static const DWORD flags[] = { 0x10, 0x10010, 0x100010 };
        cur = i & 1 ? "NtContinue, debug registers alone" : "SetThreadContext, debug registers alone";
        set_dr(me, b, 0, 0, 0xD0001);
        memset(&c, 0, sizeof c);
        c.ContextFlags = flags[i / 2]; c.Dr0 = a; c.Dr7 = 0xD0001;
        if (i & 1) CHECKX(NtContinue(&c, FALSE), !X64); else CHECKX(SetThreadContext(me, &c), TRUE);
        c = get_dr(me);
        CHECKX(c.Dr0, a); CHECKX(c.Dr1, 0); CHECKX(c.Dr7, 0xD0001 | ran);
    }
    set_dr(me, 0, 0, 0, 0);
    VirtualFree((void *)page, 0, MEM_RELEASE);
}

/* ---- classes 11 and 77 ---- */
typedef struct { HANDLE Section; void *MappedBase, *ImageBase; ULONG ImageSize, Flags; USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName; char FullPathName[256]; } MODINFO;
typedef struct { USHORT NextOffset; MODINFO b; ULONG ImageChecksum, TimeDateStamp; void *DefaultBase; } MODINFO_EX;
static const struct { const char *name; ULONG flags; USHORT count; } mods[] = {   /* RUN18 CE a, x64 and x86 alike (ntoskrnl 102 on x86) */
    { "ntoskrnl.exe", 0x8804000, 100 }, { "hal.dll", 0x8004000, 35 }, { "kd.dll", 0x8804080, 2 }, { "CLFS.SYS", 0x8004080, 4 },
    { "CI.dll", 0xC0040A0, 2 }, { "cng.sys", 0x8004080, 21 }, { "ksecdd.sys", 0x80040A0, 29 }, { "Wdf01000.sys", 0x8004080, 1 },
    { "ACPI.sys", 0x8004080, 1 }, { "pci.sys", 0x8004080, 1 }, { "volmgr.sys", 0x8004080, 1 }, { "mountmgr.sys", 0x8004080, 1 },
    { "partmgr.sys", 0x8004080, 1 }, { "CLASSPNP.SYS", 0xC004080, 2 }, { "disk.sys", 0x8004080, 1 }, { "Ntfs.sys", 0x8004080, 1 },
    { "Null.SYS", 0x49106080, 1 }, { "condrv.sys", 0x49106080, 1 }, { "Npfs.SYS", 0x49106080, 1 }, { "Msfs.SYS", 0x49106080, 1 },
    { "mup.sys", 0x8004080, 3 }, { "FLTMGR.SYS", 0x8004080, 16 }, { "NDIS.SYS", 0x8004080, 27 }, { "tcpip.sys", 0x80040A0, 1 },
    { "nsiproxy.sys", 0x49106080, 1 }, { "afd.sys", 0x49106080, 1 }, { "dxgkrnl.sys", 0x80040A0, 6 }, { "win32k.sys", 0xC004080, 5 },
    { "win32kbase.sys", 0x49106080, 3 }, { "win32kfull.sys", 0x49106080, 1 },
};
static void test_modules(void)
{
    NTF(LONG, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    HANDLE tok;
    TOKEN_PRIVILEGES tp = { 1 };
    LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &tp.Privileges[0].Luid);
    CHECKX(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok), TRUE);
    for (int on = 0; on < 2; on++) {
        tp.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL);
        const BOOL have = on && GetLastError() == ERROR_SUCCESS;
        ULONG n11 = 0, n77 = 0;
        NtQuerySystemInformation(11, NULL, 0, &n11);
        NtQuerySystemInformation(77, NULL, 0, &n77);
        BYTE *l = calloc(1, n11), *x = calloc(1, n77);
        CHECKX(NtQuerySystemInformation(11, l, n11, &n11), 0);
        CHECKX(NtQuerySystemInformation(77, x, n77, &n77), 0);
        const ULONG n = *(ULONG *)l;
        const MODINFO *m = (const MODINFO *)(l + sizeof(void *));
        const MODINFO_EX *e = (const MODINFO_EX *)x;
        ULONG known = 0;
        for (ULONG i = 0; i < n && e->NextOffset; i++, e = (const MODINFO_EX *)((const BYTE *)e + e->NextOffset)) {
            cur = m[i].FullPathName + m[i].OffsetToFileName;
            CHECKX((ULONG_PTR)e->DefaultBase, 0);
            CHECKX(e->TimeDateStamp, 0);
            CHECKX(m[i].ImageBase != NULL, have);
            for (size_t k = 0; k < sizeof mods / sizeof mods[0]; k++) {
                if (strcmp(mods[k].name, cur)) continue;
                known++;
                CHECKX(m[i].Flags, mods[k].flags); CHECKX(e->b.Flags, mods[k].flags);
                CHECKX(m[i].LoadCount, mods[k].count); CHECKX(e->b.LoadCount, mods[k].count);
            }
        }
        cur = "all"; CHECKX(known, sizeof mods / sizeof mods[0]);
        free(l); free(x);
    }
    CloseHandle(tok);
}

/* ---- NtRaiseHardError ---- */
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } USTR;
static struct { WCHAR caption[64], text[64]; HWND box; int ticks, close_at; } mb;
static BOOL CALLBACK find_box(HWND h, LPARAM p)
{
    WCHAR cls[16];
    if (GetClassNameW(h, cls, 16) && !wcscmp(cls, L"#32770")) { *(HWND *)p = h; return FALSE; }
    return TRUE;
}
static void CALLBACK tick(HWND w, UINT msg, UINT_PTR id, DWORD time)   /* in the box's message loop: reads it, closes it when close_at is reached */
{
    (void)w; (void)msg; (void)id; (void)time;
    HWND h = NULL;
    EnumThreadWindows(GetCurrentThreadId(), find_box, (LPARAM)&h);
    if (!h) return;
    if (!mb.box) { mb.box = h; GetWindowTextW(h, mb.caption, 64); GetDlgItemTextW(h, 0xFFFF, mb.text, 64); }
    if (++mb.ticks == mb.close_at) PostMessageW(h, WM_CLOSE, 0, 0);
}
static LONG (WINAPI *raise)(LONG, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
/* want_text NULL: no box */
static void hard(int line, LONG status, ULONG n, ULONG mask, const USTR *text, const USTR *caption, DWORD time, ULONG option,
                 LONG want, ULONG want_resp, const WCHAR *want_caption, const WCHAR *want_text)
{
    ULONG_PTR p[20] = { (ULONG_PTR)text, (ULONG_PTR)caption, MB_OK, time };
    ULONG resp = 0xFFFFFFFF;
    memset(&mb, 0, sizeof mb);
    mb.close_at = n == 3 ? 6 : 60;   /* three parameters: no time, it waits for us. Else the time is over long before */
    UINT_PTR id = SetTimer(NULL, 0, 15, tick);
    const LONG st = raise(status, n, mask, p, option, &resp);
    KillTimer(NULL, id);
    if (st != want || resp != want_resp) { printf("FAIL line %d: status %#lx response %ld, want %#lx %ld\n", line, st, (long)resp, want, (long)want_resp); fails++; }
    if (!!mb.box != !!want_text || (mb.box && (wcscmp(mb.caption, want_caption) || wcscmp(mb.text, want_text)))) {
        printf("FAIL line %d: box %d [%ls] \"%ls\", want [%ls] \"%ls\"\n", line, mb.box != NULL, mb.caption, mb.text, want_text ? want_caption : L"-", want_text ? want_text : L"-");
        fails++;
    }
    if (mb.box && n == 4 && mb.ticks >= mb.close_at) { printf("FAIL line %d: the box did not close after its time\n", line); fails++; }
    if (mb.box && n == 3 && mb.ticks < mb.close_at) { printf("FAIL line %d: the box did not wait\n", line); fails++; }
}
#define HARD(...) hard(__LINE__, __VA_ARGS__)
static void test_harderr(void)
{
    enum { S = 0x50000018, NOBOX = -1 };
    raise = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtRaiseHardError");
    static const WCHAR T[] = L"q1440 text", C[] = L"q1440 caption";
    const USHORT tl = sizeof T - 2, cl = sizeof C - 2;
    BYTE *pages = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(pages, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    WCHAR *edge = (WCHAR *)(pages + 0x1000 - tl);   /* the text up to the last byte before a bad page */
    memcpy(edge, T, tl);
    const USTR text = { tl, sizeof T, T }, caption = { cl, sizeof C, C };
    const USTR above = { tl, 4, T }, max0 = { tl, 0, T }, odd = { tl - 1, sizeof T, T }, odd_above = { tl - 1, 4, T }, none = { 0, 0, NULL };
    const USTR bad = { tl, sizeof T, (WCHAR *)0x1000 }, null = { 20, 20, NULL }, into = { tl + 2, tl + 2, edge }, max_into = { tl, tl + 64, edge };
    const USTR c_above = { cl, 4, C }, c_max0 = { cl, 0, C }, c_odd = { cl - 1, sizeof C, C }, c_bad = { cl, sizeof C, (WCHAR *)0x1000 };
    /* RUN18 CE f: 1 (the text, the caption) */
    HARD(S, 4, 3, &text, &caption, 60, 1, 0, 6, C, T);
    HARD(S, 4, 3, &above, &caption, 60, 0, 0, 6, C, T);
    HARD(S, 4, 3, &max0, &caption, 60, 1, 0, 6, C, T);
    HARD(S, 4, 3, &odd, &caption, 60, 1, 0, 6, C, L"q1440 tex");
    HARD(S, 4, 3, &odd_above, &caption, 60, 0, 0, 6, C, L"q1440 tex");
    HARD(S, 4, 3, &max_into, &caption, 60, 0, 0, 6, C, T);
    HARD(S, 4, 3, &text, &c_above, 60, 1, 0, 6, C, T);
    HARD(S, 4, 3, &text, &c_max0, 60, 0, 0, 6, C, T);
    HARD(S, 4, 3, &text, &c_odd, 60, 0, 0, 6, L"q1440 captio", T);
    /* 3 (buffers that are bad) */
    HARD(S, 4, 3, &none, &caption, 60, 0, 0, 6, C, L"");
    HARD(S, 4, 3, &bad, &caption, 60, 0, 0, 6, C, L"");
    HARD(S, 4, 3, &null, &caption, 60, 0, 0, 6, C, L"");
    HARD(S, 4, 3, &into, &caption, 60, 0, 0, 6, C, L"");
    HARD(S, 4, 3, &text, &none, 60, 0, 0, 6, L"Error", T);
    HARD(S, 4, 3, &text, &c_bad, 60, 0, 0, 6, L"Error", T);
    HARD(S, 4, 3, (USTR *)0x1000, &caption, 60, 0, (LONG)0xC0000005, NOBOX, NULL, NULL);
    _Alignas(16) BYTE raw[sizeof(USTR) + 1];
    memcpy(raw + 1, &text, sizeof text);
    if (X64) HARD(S, 4, 3, (USTR *)(raw + 1), &caption, 60, 0, (LONG)0x80000002, NOBOX, NULL, NULL);
    else HARD(S, 4, 3, (USTR *)(raw + 1), &caption, 60, 0, 0, 6, C, T);
    /* 2 (three parameters: no time) */
    HARD(S, 3, 3, &above, &caption, 60, 1, 0, 6, C, T);
    /* 4 and 5 */
    HARD(S, 4, 3, &text, &caption, 60, 7, 0, 6, NULL, NULL);
    HARD(S, 4, 3, &text, &caption, 60, 8, 0, 6, C, T);
    HARD(S, 4, 3, &text, &caption, 60, 9, (LONG)0xC00000F2, NOBOX, NULL, NULL);
    HARD(S, 4, 0xFFFFFFF3, &text, &caption, 60, 1, 0, 1, NULL, NULL);
    HARD(S, 5, 3, &text, &caption, 60, 1, 0, 1, NULL, NULL);
    HARD(S, 6, 3, &text, &caption, 60, 1, (LONG)0xC00000F0, NOBOX, NULL, NULL);
    HARD(S, 20, 3, &text, &caption, 60, 1, (LONG)0xC00000F0, NOBOX, NULL, NULL);
    ULONG resp = 0xFFFFFFFF;
    CHECKX((ULONG)raise(S, 4, 3, NULL, 1, &resp), 0xC00000F0); CHECKX(resp, 0xFFFFFFFF);
    CHECKX((ULONG)raise(S, 4, 3, (ULONG_PTR *)0x1000, 1, &resp), 0xC0000005); CHECKX(resp, 0xFFFFFFFF);
    SetErrorMode(SEM_FAILCRITICALERRORS);
    HARD(0x40000018, 4, 3, &text, &caption, 60, 1, 0, 0, NULL, NULL);
    HARD(S, 4, 3, &text, &caption, 60, 1, 0, 6, C, T);
    HARD((LONG)0xC0000005, 4, 3, &text, &caption, 60, 1, 0, 0, NULL, NULL);
    HARD((LONG)0xC0000144, 4, 3, &text, &caption, 60, 1, 0, 0, NULL, NULL);
    SetErrorMode(0);
    HARD(0x40000018, 4, 3, &text, &caption, 60, 1, 0, 6, C, T);
}

/* ---- class 5, the Idle process (own-tests wave_1276_bo4_antidebug_parity.c:244) ---- */
static void test_idle(void)
{
    NTF(LONG, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    typedef struct { ULONG Next, Threads; LONGLONG WorkingSetPrivateSize; ULONG HardFaults, High; ULONGLONG Cycles; LONGLONG Times[3]; USTR Name; LONG Prio; HANDLE Pid; } PROC;
    ULONG n = 0;
    BYTE *b = NULL;
    while (NtQuerySystemInformation(5, b, n, &n)) b = realloc(b, n += 8192);
    const PROC *p = (const PROC *)b;
    cur = "Idle";
    CHECKX((ULONG_PTR)p->Pid, 0);
    CHECKX(p->WorkingSetPrivateSize, 8192);
    free(b);
}

/* ---- breakpoints the system's DLLs raise in the program's name (WWA-2), and a debugger's hardware breakpoints (WWA-1) ---- */
#ifdef _WIN64
#define PCREG Rip
#else
#define PCREG Eip
#endif
static void WINAPI own_int3(void) { __asm__ volatile("int3"); }
static void WINAPI raise_bp(void) { RaiseException(EXCEPTION_BREAKPOINT, 0, 0, NULL); }
static void (WINAPI *break_fn(int i))(void)
{
    static const char *const dll[] = { "kernel32", "kernelbase", "ntdll", "ntdll" }, *const fn[] = { "DebugBreak", "DebugBreak", "DbgBreakPoint", "DbgUserBreakPoint" };
    return i == 4 ? own_int3 : i == 5 ? raise_bp : (void *)GetProcAddress(GetModuleHandleA(dll[i]), fn[i]);
}
static const char *const break_name[] = { "kernel32 DebugBreak", "kernelbase DebugBreak", "DbgBreakPoint", "DbgUserBreakPoint", "the program's int3", "RaiseException(80000003)" };
static int hits, at_int3, in_system, one_param;
static BYTE *bp_at;
static LONG bp_seen(EXCEPTION_RECORD *r, CONTEXT *c)
{
    if (r->ExceptionCode != EXCEPTION_BREAKPOINT) return 0;
    HMODULE m = NULL;
    hits++;
    bp_at = r->ExceptionAddress;
    one_param = r->NumberParameters == 1 && !r->ExceptionInformation[0];
    at_int3 = *(BYTE *)r->ExceptionAddress == 0xCC && c->PCREG == (ULONG_PTR)r->ExceptionAddress;
    in_system = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, r->ExceptionAddress, &m) && m != GetModuleHandleA(NULL);
    if (at_int3) c->PCREG++;
    return 1;
}
static LONG CALLBACK bp_veh(EXCEPTION_POINTERS *ep) { return bp_seen(ep->ExceptionRecord, ep->ContextRecord) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; }
int bp_frame(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *disp)   /* a frame's handler */
{
    (void)frame; (void)disp;
    return !(r->ExceptionFlags & 0x66) && bp_seen(r, c) ? 0 /* ExceptionContinueExecution */ : 1;
}
void guarded(void (WINAPI *fn)(void));   /* calls fn below a frame whose handler is bp_frame */
#ifdef _WIN64
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n\tsubq $40, %rsp\n.seh_stackalloc 40\n.seh_endprologue\n"
        "\tcall *%rcx\n\tnop\n\taddq $40, %rsp\n\tret\n.seh_handler bp_frame, @except\n.seh_endproc\n");
#else
__asm__(".text\n.globl _guarded\n_guarded:\n\tpushl $_bp_frame\n\tpushl %fs:0\n\tmovl %esp, %fs:0\n\tcall *12(%esp)\n\tpopl %fs:0\n\taddl $4, %esp\n\tret\n");
#endif
static volatile int went;
static void __attribute__((noinline)) hw_1(void) { went++; }
static void __attribute__((noinline)) hw_2(void) { went += 2; }
static DWORD WINAPI hw_thread(void *p) { (void)p; hw_2(); return 0; }
static int child(const char *what)
{
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    if (*what != 'd') { break_fn(atoi(what))(); return 1; }   /* no handler: the process ends */
    OutputDebugStringA("ww");
    break_fn(0)();
    hw_1();
    WaitForSingleObject(CreateThread(NULL, 0, hw_thread, NULL, 0, NULL), INFINITE);
    return went == 3 ? 7 : 1;
}
static HANDLE start(const char *what, DWORD flags, PROCESS_INFORMATION *pi)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 40];
    STARTUPINFOA si = { .cb = sizeof si };
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, what);
    memset(pi, 0, sizeof *pi);
    CHECKX(CreateProcessA(exe, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi), TRUE);
    return pi->hProcess;
}
static void test_break(void)
{
    for (int i = 0; i < 6; i++) {
        void (WINAPI *fn)(void) = break_fn(i);
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        cur = break_name[i];
        for (int frame = 0; frame < 2; frame++) {
            hits = at_int3 = in_system = one_param = 0;
            void *h = frame ? NULL : AddVectoredExceptionHandler(1, bp_veh);
            if (frame) guarded(fn); else fn();
            if (h) RemoveVectoredExceptionHandler(h);
            CHECKX(hits, 1); CHECKX(at_int3, i != 5); CHECKX(in_system, i != 4); CHECKX(one_param, i != 5);
            /* where the breakpoint lies: p28_sweep278 and p29_sweep278 q1440.brk.vectored_handler.*, x64 and x86 */
            if (i < 2) { CHECKX((ULONG_PTR)bp_at, (ULONG_PTR)break_fn(1) + 2); CHECKX(memcmp(bp_at, "\xCC\xC3\xCC\xCC\xCC\xCC\xCC\xCC", 8), 0); }
            else if (i < 4) CHECKX((ULONG_PTR)bp_at, (ULONG_PTR)fn);
        }
        if (i < 2) {   /* its own breakpoint: ntdll's overwritten with ret does not matter (p29_sweep278) */
            BYTE *nt = (BYTE *)break_fn(2);
            DWORD old;
            CHECKX(VirtualProtect(nt, 1, PAGE_EXECUTE_READWRITE, &old), TRUE);
            nt[0] = 0xC3;
            hits = 0;
            guarded(fn);
            CHECKX(hits, 1);
            nt[0] = 0xCC;
            VirtualProtect(nt, 1, old, &old);
        }
        char n[2] = { (char)('0' + i), 0 };
        if (!start(n, 0, &pi)) continue;
        CHECKX(WaitForSingleObject(pi.hProcess, 10000), WAIT_OBJECT_0);
        CHECKX(GetExitCodeProcess(pi.hProcess, &code), TRUE); CHECKX(code, 0x80000003u);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    cur = "-";
}
/* Where a debugger sets Dr0 (execute), what it reads there and at the thread's next event, and whether it hits: recorded on 26100, x64 and
 * x86, p28_sweep277 q1440.event.at_* (armed_1, armed_execute_F_write_A) and p29_sweep282 q1440.change.write_A_watch.* */
enum { AT_CREATE, AT_DLL_1, AT_DLL_2, AT_BREAK_1, AT_BREAK_2, AT_THREAD, AT_STRING, AT_COUNT };
static const struct { const char *name; int hits, next; } dbg_case[AT_COUNT] = {   /* next: 0 all 0, 1 as set, 2 as set and the thread has run, -1 not recorded */
    { "set at CREATE_PROCESS", 1, 1 }, { "set at the first LOAD_DLL", 1, 2 }, { "set at the second LOAD_DLL", 0, -1 }, { "set at the first breakpoint", 0, 0 },
    { "set at the program's DebugBreak", 1, -1 }, { "set at CREATE_THREAD", 1, -1 }, { "set at a string's event", 1, 2 } };
static void test_debugger_case(int at)
{
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    ULONG_PTR f = at == AT_THREAD ? (ULONG_PTR)hw_2 : (ULONG_PTR)hw_1;
    const int two = at == AT_THREAD;   /* there with Dr1, and Dr0 armed too for a function this thread does not run */
    const DWORD arm = two ? 5 : 1, ran = arm | (X64 ? 0x400 : 0);
    int bps = 0, dlls = 0, steps = 0, is_set = 0;
    DWORD code = 0;
    HANDLE t = NULL;
    cur = dbg_case[at].name;
    if (!start("d", DEBUG_ONLY_THIS_PROCESS, &pi)) return;
    for (int n = 0; n < 500 && WaitForDebugEvent(&ev, 10000); n++) {
        DWORD go = DBG_CONTINUE;
        int here = -1;
        const EXCEPTION_RECORD *r = &ev.u.Exception.ExceptionRecord;
        if (ev.dwDebugEventCode != CREATE_THREAD_DEBUG_EVENT && ev.dwDebugEventCode != EXIT_THREAD_DEBUG_EVENT) t = pi.hThread;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            f += (ULONG_PTR)ev.u.CreateProcessInfo.lpBaseOfImage - (ULONG_PTR)GetModuleHandleA(NULL);
            CloseHandle(ev.u.CreateProcessInfo.hFile);
            here = AT_CREATE;
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            CloseHandle(ev.u.LoadDll.hFile);
            dlls++;
            here = dlls == 1 ? AT_DLL_1 : dlls == 2 ? AT_DLL_2 : -1;
        } else if (ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) { t = ev.u.CreateThread.hThread; here = AT_THREAD; }
        else if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) here = AT_STRING;
        else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (r->ExceptionCode == EXCEPTION_SINGLE_STEP && at == AT_THREAD) t = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
            CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
            CHECKX(GetThreadContext(t, &c), TRUE);
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT) {   /* 1: the loader's; 2: DebugBreak */
                CHECKX(c.PCREG, (ULONG_PTR)r->ExceptionAddress + 1);
                here = !bps++ ? AT_BREAK_1 : AT_BREAK_2;
            } else if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) {
                CHECKX((ULONG_PTR)r->ExceptionAddress, f); steps++;
                CONTEXT h = get_dr(t);
                CHECKX(two ? h.Dr1 : h.Dr0, f); CHECKX(h.Dr6, two ? 0xFFFF0FF2 : 0xFFFF0FF1); CHECKX(h.Dr7, ran);
                c.EFlags |= 0x10000;   /* RF: go on over it */
                CHECKX(SetThreadContext(t, &c), TRUE);
            } else go = DBG_EXCEPTION_NOT_HANDLED;
        }
        if (is_set == 1 && here >= 0) {
            is_set = 2;
            CONTEXT c = get_dr(t);
            const int next = dbg_case[at].next;
            if (next >= 0) { CHECKX(c.Dr0, next ? f : 0); CHECKX(c.Dr7, next == 2 ? ran : next); CHECKX(c.Dr6, next == 2 ? 0xFFFF0FF0 : 0); }
        }
        if (here == at) {
            is_set = 1;
            const ULONG_PTR other = f - (ULONG_PTR)hw_2 + (ULONG_PTR)hw_1;
            set_dr(t, two ? other : f, two ? f : 0, 0, arm);
            CONTEXT c = get_dr(t);
            CHECKX(c.Dr0, two ? other : f); CHECKX(c.Dr1, two ? f : 0); CHECKX(c.Dr2 | c.Dr3 | c.Dr6, 0); CHECKX(c.Dr7, arm);
        }
        CHECKX(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, go), TRUE);
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = ev.u.ExitProcess.dwExitCode; break; }
    }
    CHECKX(is_set, at == AT_THREAD ? 1 : 2); CHECKX(bps, 2); CHECKX(steps, dbg_case[at].hits); CHECKX(code, 7);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static void test_debugger(void)
{
    for (int at = 0; at < AT_COUNT; at++) test_debugger_case(at);
    cur = "-";
}

/* each once, or twice where only the first call was logged; tests/run_tests.sh looks for the lines */
static void test_log(void)
{
    NTF(LONG, NtQuerySystemInformation, ULONG, void *, ULONG, ULONG *);
    NTF(LONG, NtSetContextThread, HANDLE, CONTEXT *);
    NTF(LONG, NtRaiseHardError, LONG, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
    static char buf[4 << 20];
    ULONG got, resp;
    for (int i = 0; i < 2; i++) {
        CHECKX(NtQuerySystemInformation(77, buf, sizeof buf, &got), 0);
        CHECKX(NtQuerySystemInformation(64, buf, sizeof buf, &got), 0);
    }
    CONTEXT c = { .ContextFlags = CONTEXT_DEBUG_REGISTERS, .Dr1 = 0x12345678 };
    CHECKX(NtSetContextThread(GetCurrentThread(), &c), 0);
    struct { USHORT len, max; const WCHAR *s; } text = { 9, 2, L"text" };
    ULONG_PTR params[4] = { (ULONG_PTR)&text, (ULONG_PTR)&text, 0, 1 };
    CHECKX(NtRaiseHardError(0x50000018, 4, 3, params, 7, &resp), 0);   /* 7: no box */
    HANDLE f = CreateFileW(L"ww_answers_log.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD n;
    CHECKX(f != INVALID_HANDLE_VALUE && WriteFile(f, buf, 5000, &n, NULL), TRUE);
    CHECKX(SetFilePointer(f, 0, NULL, FILE_BEGIN), 0);
    CHECKX(ReadFile(f, buf, 123, &n, NULL) && n == 123, TRUE);
    CloseHandle(f);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } groups[] = {
        { "dr", test_dr }, { "modules", test_modules }, { "harderr", test_harderr }, { "idle", test_idle }, { "log", test_log },
        { "break", test_break }, { "debugger", test_debugger } };
    int ran = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argv[2]);
    for (size_t i = 0; i < sizeof groups / sizeof groups[0]; i++)
        if (argc > 1 && !strcmp(argv[1], groups[i].name)) { groups[i].fn(); ran = 1; }
    if (ran && !fails) printf("WW ANSWERS %s OK\n", argv[1]);
    return ran && !fails ? 0 : 1;
}
