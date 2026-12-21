/* Wave Z (1439): kernel32:process CREATE_SUSPENDED PEB/TEB pre-resume state & remote-thread restore
 * + actctx Section 1 (ACTIVATION_CONTEXT_SECTION_ASSEMBLY_INFORMATION) Win11 10.0.26100 parity. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_;
typedef struct {
    NTSTATUS ExitStatus;
    void *TebBaseAddress;
    struct { HANDLE UniqueProcess, UniqueThread; } ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority, BasePriority;
} TBI_;

#ifdef _WIN64
#define OFF_PEB_IMAGEBASE   0x010
#define OFF_PEB_LDR         0x018
#define OFF_PEB_PROCHEAP    0x030
#define OFF_PEB_FASTPEBLOCK 0x038
#define OFF_PEB_TLSBM       0x078
#define OFF_PEB_TLSEXPBM    0x238
#define OFF_PEB_LOADERLOCK  0x110
#define OFF_PEB_OSMAJOR     0x118
#define OFF_TEB_PEB         0x060
#define OFF_TEB_LCID        0x108
#define OFF_TEB_TLSEXP      0x1780
#define OFF_TEB_FLS         0x17C8
#else
#define OFF_PEB_IMAGEBASE   0x008
#define OFF_PEB_LDR         0x00C
#define OFF_PEB_PROCHEAP    0x018
#define OFF_PEB_FASTPEBLOCK 0x01C
#define OFF_PEB_TLSBM       0x040
#define OFF_PEB_TLSEXPBM    0x150
#define OFF_PEB_LOADERLOCK  0x0A0
#define OFF_PEB_OSMAJOR     0x0A4
#define OFF_TEB_PEB         0x030
#define OFF_TEB_LCID        0x0C4
#define OFF_TEB_TLSEXP      0x0F94
#define OFF_TEB_FLS         0x0FB4
#endif

static void *read_ptr(const BYTE *buf, size_t off)
{
    void *p = NULL;
    memcpy(&p, buf + off, sizeof p);
    return p;
}

static ULONG read_u32(const BYTE *buf, size_t off)
{
    ULONG v = 0;
    memcpy(&v, buf + off, sizeof v);
    return v;
}

static DWORD WINAPI remote_probe_fn(void *arg)
{
    (void)arg;
    HANDLE hp = GetProcessHeap();
    if (!hp) return 11;
    void *p = HeapAlloc(hp, HEAP_ZERO_MEMORY, 32);
    if (!p) return 12;
    HeapFree(hp, 0, p);
    return 42;
}

static DWORD WINAPI remote_early_hold_fn(void *arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    if (!pNqip) return 20;
    PBI_ pbi = {};
    if (pNqip(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) != 0 || !pbi.PebBaseAddress) return 21;
    const BYTE *peb = (const BYTE *)pbi.PebBaseAddress;
    /* Sample across 600ms to span the child's 400ms TT_TEST_START_DELAY_MS and suspended_peb_hide() */
    for (int i = 0; i < 60; i++) {
        if (!read_ptr(peb, OFF_PEB_LDR)) return 22;
        if (!read_ptr(peb, OFF_PEB_PROCHEAP)) return 23;
        if (!GetProcessHeap()) return 24;
        Sleep(10);
    }
    return 77;
}

static int run_inject_helper(void)
{
    /* Signal parent that we are warm and blocked on ReadFile before parent spawns the delayed child */
    DWORD wn = 0;
    char ready = 'R';
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &ready, 1, &wn, NULL) || wn != 1) return 29;
    DWORD pid = 0;
    DWORD rd = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &pid, sizeof pid, &rd, NULL) || rd != sizeof pid) return 30;

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    if (!pNqip) return 30;

    HANDLE hp = NULL;
    for (int tries = 0; tries < 50 && !hp; tries++) {
        hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!hp) Sleep(5);
    }
    if (!hp) return 31;

    /* Non-parent handle: NtQueryInformationProcess reads proclist PEB (published at tt_proclist_register,
     * right BEFORE TT_TEST_START_DELAY_MS=400 and suspended_peb_hide()) without waiting on TT_MAIN_READY. */
    PBI_ pbi = {};
    for (int tries = 0; tries < 50 && !pbi.PebBaseAddress; tries++) {
        if (pNqip(hp, 0, &pbi, sizeof pbi, NULL) != 0 || !pbi.PebBaseAddress) {
            pbi.PebBaseAddress = NULL;
            Sleep(5);
        }
    }
    if (!pbi.PebBaseAddress) { CloseHandle(hp); return 32; }

    BYTE peb_buf[0x300] = {};
    SIZE_T got = 0;
    if (!ReadProcessMemory(hp, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got) || got != sizeof peb_buf) {
        CloseHandle(hp);
        return 32;
    }
    /* Prove we arrived BEFORE suspended_peb_hide() ran (during TT_TEST_START_DELAY_MS=400) */
    if (!read_ptr(peb_buf, OFF_PEB_LDR) || !read_ptr(peb_buf, OFF_PEB_PROCHEAP)) {
        CloseHandle(hp);
        return 33;
    }

    void *child_base = read_ptr(peb_buf, OFF_PEB_IMAGEBASE);
    if (!child_base) { CloseHandle(hp); return 34; }
    void *my_base = (void *)GetModuleHandleA(NULL);
    LPTHREAD_START_ROUTINE rfn = (LPTHREAD_START_ROUTINE)((BYTE *)child_base + ((BYTE *)(void *)remote_early_hold_fn - (BYTE *)my_base));

    HANDLE rt = NULL;
    for (int tries = 0; tries < 50 && !rt; tries++) {
        rt = CreateRemoteThread(hp, NULL, 0, rfn, NULL, 0, NULL);
        if (!rt) Sleep(5);
    }
    if (!rt) { CloseHandle(hp); return 35; }
    if (WaitForSingleObject(rt, 10000) != WAIT_OBJECT_0) { CloseHandle(rt); CloseHandle(hp); return 36; }
    DWORD rec = 0;
    BOOL ok = GetExitCodeThread(rt, &rec);
    CloseHandle(rt);
    CloseHandle(hp);
    if (!ok || rec != 77) return rec ? (int)rec : 37;
    return 0;
}

static int run_child_verify(ULONG expect_lcid)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    nqit_t pNqit = (nqit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    if (!pNqip || !pNqit) return 2;

    PBI_ pbi = {};
    TBI_ tbi = {};
    if (pNqip(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) != 0 || !pbi.PebBaseAddress) return 3;
    if (pNqit(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) != 0 || !tbi.TebBaseAddress) return 4;

    const BYTE *peb = (const BYTE *)pbi.PebBaseAddress;
    const BYTE *teb = (const BYTE *)tbi.TebBaseAddress;
    if (!read_ptr(peb, OFF_PEB_LDR)) return 5;
    if (!read_ptr(peb, OFF_PEB_FASTPEBLOCK)) return 6;
    if (!read_ptr(peb, OFF_PEB_TLSBM)) return 7;
    if (!read_ptr(peb, OFF_PEB_TLSEXPBM)) return 8;
    if (!read_ptr(peb, OFF_PEB_LOADERLOCK)) return 9;
    HANDLE hp = GetProcessHeap();
    if (!hp || read_ptr(peb, OFF_PEB_PROCHEAP) != hp) return 10;
    ULONG got_lcid = read_u32(teb, OFF_TEB_LCID);
    if (expect_lcid ? (got_lcid != expect_lcid) : (got_lcid == 0)) return 11;
    if (!read_ptr(teb, OFF_TEB_TLSEXP)) return 12;

    DWORD ti = TlsAlloc();
    if (ti == TLS_OUT_OF_INDEXES) return 13;
    TlsSetValue(ti, (void *)(ULONG_PTR)0x55AAu);
    if (TlsGetValue(ti) != (void *)(ULONG_PTR)0x55AAu) return 14;
    TlsFree(ti);

    DWORD fi = FlsAlloc(NULL);
    if (fi == FLS_OUT_OF_INDEXES) return 15;
    FlsSetValue(fi, (void *)(ULONG_PTR)0x77BBu);
    if (FlsGetValue(fi) != (void *)(ULONG_PTR)0x77BBu) return 16;
    if (!read_ptr(teb, OFF_TEB_FLS)) return 17;
    FlsFree(fi);
    return 0;
}

static void test_suspended_peb_teb(const char *exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    nqit_t pNqit = (nqit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    CHECK(pNqip && pNqit, "NtQueryInformationProcess/Thread missing");
    if (!pNqip || !pNqit) return;

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);

    /* 1. CREATE_SUSPENDED: PEB loader/heap/TLS and TEB locale/TLS-exp/FLS must be NULL/0 until ResumeThread */
    {
        STARTUPINFOA si = {};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(CREATE_SUSPENDED) failed err=%lu", GetLastError());
        if (ok) {
            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(suspended) err=%lu", GetLastError());

            PBI_ pbi = {};
            TBI_ tbi = {};
            CHECK(pNqip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL,
                  "NtQueryInformationProcess(suspended) failed");
            CHECK(pNqit(pi.hThread, 0, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress != NULL,
                  "NtQueryInformationThread(suspended) failed");

            BYTE peb_buf[0x300] = {};
            BYTE teb_buf[0x1800] = {};
            SIZE_T got = 0;
            CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got) && got == sizeof peb_buf,
                  "ReadProcessMemory(PEB) failed err=%lu", GetLastError());
            CHECK(ReadProcessMemory(pi.hProcess, tbi.TebBaseAddress, teb_buf, sizeof teb_buf, &got) && got == sizeof teb_buf,
                  "ReadProcessMemory(TEB) failed err=%lu", GetLastError());

            CHECK(read_ptr(peb_buf, OFF_PEB_IMAGEBASE) != NULL, "suspended PEB.ImageBaseAddress is NULL");
            CHECK(read_u32(peb_buf, OFF_PEB_OSMAJOR) != 0, "suspended PEB.OSMajorVersion is 0");
            CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL, "suspended PEB.Ldr=%p want NULL", read_ptr(peb_buf, OFF_PEB_LDR));
            CHECK(read_ptr(peb_buf, OFF_PEB_FASTPEBLOCK) == NULL, "suspended PEB.FastPebLock=%p want NULL", read_ptr(peb_buf, OFF_PEB_FASTPEBLOCK));
            CHECK(read_ptr(peb_buf, OFF_PEB_TLSBM) == NULL, "suspended PEB.TlsBitmap=%p want NULL", read_ptr(peb_buf, OFF_PEB_TLSBM));
            CHECK(read_ptr(peb_buf, OFF_PEB_TLSEXPBM) == NULL, "suspended PEB.TlsExpansionBitmap=%p want NULL", read_ptr(peb_buf, OFF_PEB_TLSEXPBM));
            CHECK(read_ptr(peb_buf, OFF_PEB_LOADERLOCK) == NULL, "suspended PEB.LoaderLock=%p want NULL", read_ptr(peb_buf, OFF_PEB_LOADERLOCK));
            CHECK(read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL, "suspended PEB.ProcessHeap=%p want NULL", read_ptr(peb_buf, OFF_PEB_PROCHEAP));

            CHECK(read_ptr(teb_buf, OFF_TEB_PEB) == pbi.PebBaseAddress, "suspended TEB.Peb mismatch");
            CHECK(read_u32(teb_buf, OFF_TEB_LCID) == 0, "suspended TEB.CurrentLocale=%#lx want 0", (unsigned long)read_u32(teb_buf, OFF_TEB_LCID));
            CHECK(read_ptr(teb_buf, OFF_TEB_TLSEXP) == NULL, "suspended TEB.TlsExpansionSlots=%p want NULL", read_ptr(teb_buf, OFF_TEB_TLSEXP));
            CHECK(read_ptr(teb_buf, OFF_TEB_FLS) == NULL, "suspended TEB.FlsSlots=%p want NULL", read_ptr(teb_buf, OFF_TEB_FLS));

            CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread failed err=%lu", GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "child wait timeout");
            DWORD ec = 999;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "resumed child verify failed ec=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* 2. Failed CreateRemoteThread & CREATE_SUSPENDED CreateRemoteThread keep PEB hidden until ResumeThread(rt) */
    {
        STARTUPINFOA si = {};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(remote-thread) failed err=%lu", GetLastError());
        if (ok) {
            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(rt) err=%lu", GetLastError());

            PBI_ pbi = {};
            CHECK(pNqip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL, "nqip(rt) failed");
            BYTE peb_buf[0x300] = {};
            SIZE_T got = 0;
            CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-pre) failed");
            CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL,
                  "rt-pre PEB not hidden ldr=%p heap=%p", read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));

            void *child_base = read_ptr(peb_buf, OFF_PEB_IMAGEBASE);
            void *my_base = (void *)GetModuleHandleA(NULL);
            LPTHREAD_START_ROUTINE rfn = (LPTHREAD_START_ROUTINE)((BYTE *)child_base + ((BYTE *)(void *)remote_probe_fn - (BYTE *)my_base));

            /* 2a. Failing CreateRemoteThread (impossible stack reservation > user VA limit) must NOT prematurely restore PEB */
            SIZE_T huge_stack = ((SIZE_T)1 << (sizeof(SIZE_T) * 8 - 1));
            HANDLE rt_bad = CreateRemoteThread(pi.hProcess, NULL, huge_stack, rfn, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            CHECK(rt_bad == NULL, "CreateRemoteThread(huge stack) unexpectedly succeeded");
            if (rt_bad) CloseHandle(rt_bad);
            memset(peb_buf, 0, sizeof peb_buf);
            CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-bad) failed");
            CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL,
                  "failed CreateRemoteThread prematurely restored PEB ldr=%p heap=%p", read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));

            /* 2b. CREATE_SUSPENDED CreateRemoteThread must NOT restore PEB until ResumeThread(rt) */
            HANDLE rt = CreateRemoteThread(pi.hProcess, NULL, 0, rfn, NULL, CREATE_SUSPENDED, NULL);
            CHECK(rt != NULL, "CreateRemoteThread(CREATE_SUSPENDED) failed err=%lu", GetLastError());
            if (rt) {
                memset(peb_buf, 0, sizeof peb_buf);
                CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-susp) failed");
                CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL,
                      "CREATE_SUSPENDED remote thread prematurely restored PEB ldr=%p heap=%p",
                      read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));

                CHECK(ResumeThread(rt) == 1, "ResumeThread(rt) failed err=%lu", GetLastError());
                CHECK(WaitForSingleObject(rt, 10000) == WAIT_OBJECT_0, "remote thread timeout");
                DWORD rec = 0;
                CHECK(GetExitCodeThread(rt, &rec) && rec == 42, "remote thread exit=%lu want 42", (unsigned long)rec);
                CloseHandle(rt);
                memset(peb_buf, 0, sizeof peb_buf);
                CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-post) failed");
                CHECK(read_ptr(peb_buf, OFF_PEB_LDR) != NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) != NULL,
                      "rt-post PEB not restored ldr=%p heap=%p", read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* 3. Early remote thread started BEFORE TT_MAIN_READY (during TT_TEST_START_DELAY_MS=400) via a
     * pre-warmed non-parent OpenProcess helper (so tt_spawn_wait_setup does not wait for TT_MAIN_READY)
     * must latch state=2 so suspended_peb_hide() never zeroes PEB underneath the live remote thread. */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE pr = NULL, pw = NULL, rr = NULL, rw = NULL;
        CHECK(CreatePipe(&pr, &pw, &sa, 0) && CreatePipe(&rr, &rw, &sa, 0), "CreatePipe(inject) failed");
        SetHandleInformation(pw, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(rr, HANDLE_FLAG_INHERIT, 0);

        char icmd[MAX_PATH + 32];
        snprintf(icmd, sizeof icmd, "\"%s\" inject", exe);
        STARTUPINFOA isi = {};
        isi.cb = sizeof isi;
        isi.dwFlags = STARTF_USESTDHANDLES;
        isi.hStdInput = pr;
        isi.hStdOutput = rw;
        isi.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION ipi = {};
        BOOL iok = CreateProcessA(NULL, icmd, NULL, NULL, TRUE, 0, NULL, NULL, &isi, &ipi);
        CloseHandle(pr);
        CloseHandle(rw);
        CHECK(iok, "CreateProcessA(inject helper) failed err=%lu", GetLastError());
        if (iok) {
            /* Wait until helper process is warm and ready before starting the delayed child */
            char rbyte = 0;
            DWORD rrd = 0;
            CHECK(ReadFile(rr, &rbyte, 1, &rrd, NULL) && rrd == 1 && rbyte == 'R', "inject helper ready handshake failed");
            CloseHandle(rr); rr = NULL;

            SetEnvironmentVariableA("TT_TEST_START_DELAY_MS", "400");
            STARTUPINFOA si = {};
            si.cb = sizeof si;
            PROCESS_INFORMATION pi = {};
            BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            SetEnvironmentVariableA("TT_TEST_START_DELAY_MS", NULL);
            CHECK(ok, "CreateProcessA(early-rt) failed err=%lu", GetLastError());
            if (ok) {
                /* Send child PID immediately without touching pi.hProcess (any call on pi.hProcess may wait
                 * for TT_MAIN_READY via tt_spawn_wait_setup). */
                DWORD wn = 0;
                CHECK(WriteFile(pw, &pi.dwProcessId, sizeof pi.dwProcessId, &wn, NULL) && wn == sizeof pi.dwProcessId,
                      "WriteFile(inject) failed");
                CloseHandle(pw); pw = NULL;

                CHECK(WaitForSingleObject(ipi.hProcess, 15000) == WAIT_OBJECT_0, "inject helper timeout");
                DWORD iec = 999;
                CHECK(GetExitCodeProcess(ipi.hProcess, &iec) && iec == 0,
                      "inject helper failed ec=%lu (33=late, 22/23/24=PEB zeroed under live thread)", (unsigned long)iec);

                /* Now verify child reached TT_MAIN_READY and PEB is still non-NULL */
                CONTEXT ctx = {};
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(early-rt) err=%lu", GetLastError());
                PBI_ pbi = {};
                CHECK(pNqip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL, "nqip(early-rt) failed");
                BYTE peb_buf[0x300] = {};
                SIZE_T got = 0;
                CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(early-rt-post) failed");
                CHECK(read_ptr(peb_buf, OFF_PEB_LDR) != NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) != NULL,
                      "early-rt PEB zeroed after TT_MAIN_READY ldr=%p heap=%p",
                      read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));

                TerminateProcess(pi.hProcess, 0);
                WaitForSingleObject(pi.hProcess, 10000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            CloseHandle(ipi.hThread);
            CloseHandle(ipi.hProcess);
        }
        if (pw) CloseHandle(pw);
        if (rr) CloseHandle(rr);
    }

    /* 4. Custom non-zero write by parent to a hidden field (TEB.CurrentLocale) before ResumeThread is preserved */
    {
        char cmd_lcid[MAX_PATH + 32];
        snprintf(cmd_lcid, sizeof cmd_lcid, "\"%s\" child-lcid", exe);
        STARTUPINFOA si = {};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(NULL, cmd_lcid, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(custom-lcid) failed err=%lu", GetLastError());
        if (ok) {
            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(custom-lcid) err=%lu", GetLastError());

            TBI_ tbi = {};
            CHECK(pNqit(pi.hThread, 0, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress != NULL, "nqit(custom-lcid) failed");
            ULONG custom_lcid = 0x0407u;
            SIZE_T written = 0;
            CHECK(WriteProcessMemory(pi.hProcess, (BYTE *)tbi.TebBaseAddress + OFF_TEB_LCID, &custom_lcid, sizeof custom_lcid, &written) && written == sizeof custom_lcid,
                  "WriteProcessMemory(TEB.CurrentLocale) failed err=%lu", GetLastError());
            CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread(custom-lcid) failed err=%lu", GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "custom-lcid child timeout");
            DWORD ec = 999;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "custom-lcid child failed ec=%lu (custom write clobbered?)", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

static void test_actctx_section1(void)
{
    char tmp[MAX_PATH] = {}, dir[MAX_PATH] = {};
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0, "GetTempPathA failed");
    snprintf(dir, sizeof dir, "%sw1439_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    char app_m[MAX_PATH], asm_m[MAX_PATH], dll_p[MAX_PATH];
    snprintf(app_m, sizeof app_m, "%s\\app.manifest", dir);
    snprintf(asm_m, sizeof asm_m, "%s\\w1439_priv_asm.manifest", dir);
    snprintf(dll_p, sizeof dll_p, "%s\\w1439_priv.dll", dir);

    const char *app_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"w1439_root_app\" version=\"2.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  <dependency><dependentAssembly>\n"
        "    <assemblyIdentity type=\"win32\" name=\"w1439_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  </dependentAssembly></dependency>\n"
        "</assembly>\n";
    const char *asm_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"w1439_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  <file name=\"w1439_priv.dll\"/>\n"
        "</assembly>\n";

    DWORD wn = 0;
    HANDLE hf = CreateFileA(app_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, app_xml, (DWORD)strlen(app_xml), &wn, NULL); CloseHandle(hf); }
    hf = CreateFileA(asm_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, asm_xml, (DWORD)strlen(asm_xml), &wn, NULL); CloseHandle(hf); }
    hf = CreateFileA(dll_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "MZ", 2, &wn, NULL); CloseHandle(hf); }

    ACTCTXA ac = {};
    ac.cbSize = sizeof ac;
    ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ac.lpSource = app_m;
    ac.lpAssemblyDirectory = dir;
    HANDLE hctx = CreateActCtxA(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA failed err=%lu", GetLastError());
    if (hctx != INVALID_HANDLE_VALUE) {
        ULONG_PTR ck = 0;
        CHECK(ActivateActCtx(hctx, &ck), "ActivateActCtx failed");

        typedef NTSTATUS (WINAPI *rtl_find_t)(ULONG, const void *, ULONG, const USTR_ *, void *);
        rtl_find_t pRtlFind = (rtl_find_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFindActivationContextSectionString");

        /* Bare short name must fail with ERROR_SXS_KEY_NOT_FOUND / STATUS_SXS_KEY_NOT_FOUND (Win11 26100) */
        ACTCTX_SECTION_KEYED_DATA kd = {};
        kd.cbSize = sizeof kd;
        SetLastError(0);
        BOOL ok_bare = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1, L"w1439_priv_asm", &kd);
        CHECK(!ok_bare && GetLastError() == 14007, "sec1 bare ok=%d err=%lu want 14007", ok_bare, GetLastError());
        if (pRtlFind) {
            WCHAR bare_w[] = L"w1439_priv_asm";
            USTR_ us = { (USHORT)(wcslen(bare_w) * 2), (USHORT)sizeof bare_w, bare_w };
            memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
            NTSTATUS st = pRtlFind(0, NULL, 1, &us, &kd);
            CHECK(st == (NTSTATUS)0xC0150008, "RtlFind sec1 bare st=%#lx want STATUS_SXS_KEY_NOT_FOUND", (unsigned long)st);
        }

        /* Full canonical encoded assembly identity succeeds (case-insensitive) for dependent (roster 2) and root (roster 1) */
        const WCHAR *dep_id = L"w1439_priv_asm,processorArchitecture=\"*\",type=\"win32\",version=\"1.0.0.0\"";
        const WCHAR *dep_id_up = L"W1439_PRIV_ASM,PROCESSORARCHITECTURE=\"*\",TYPE=\"WIN32\",VERSION=\"1.0.0.0\"";
        const WCHAR *root_id = L"w1439_root_app,processorArchitecture=\"*\",type=\"win32\",version=\"2.0.0.0\"";

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_dep = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1, dep_id, &kd);
        CHECK(ok_dep && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2 && kd.ulFlags == 0,
              "sec1 dep ok=%d data=%p roster=%lu flags=%lu", ok_dep, kd.lpData, (unsigned long)kd.ulAssemblyRosterIndex, (unsigned long)kd.ulFlags);

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_up = FindActCtxSectionStringW(0, NULL, 1, dep_id_up, &kd);
        CHECK(ok_up && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2,
              "sec1 dep upper ok=%d roster=%lu", ok_up, (unsigned long)kd.ulAssemblyRosterIndex);

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_root = FindActCtxSectionStringW(0, NULL, 1, root_id, &kd);
        CHECK(ok_root && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 1,
              "sec1 root ok=%d roster=%lu", ok_root, (unsigned long)kd.ulAssemblyRosterIndex);

        if (pRtlFind) {
            WCHAR dep_buf[128];
            lstrcpynW(dep_buf, dep_id, 128);
            USTR_ us = { (USHORT)(wcslen(dep_buf) * 2), (USHORT)sizeof dep_buf, dep_buf };
            memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
            NTSTATUS st = pRtlFind(0, NULL, 1, &us, &kd);
            CHECK(st == 0 && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2,
                  "RtlFind sec1 dep st=%#lx roster=%lu", (unsigned long)st, (unsigned long)kd.ulAssemblyRosterIndex);
        }

        DeactivateActCtx(0, ck);
        ReleaseActCtx(hctx);
    }

    DeleteFileA(dll_p);
    DeleteFileA(asm_m);
    DeleteFileA(app_m);
    RemoveDirectoryA(dir);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child") == 0)
        return run_child_verify(0);
    if (argc >= 2 && strcmp(argv[1], "child-lcid") == 0)
        return run_child_verify(0x0407u);
    if (argc >= 2 && strcmp(argv[1], "inject") == 0)
        return run_inject_helper();

    char exe[MAX_PATH] = {};
    CHECK(GetModuleFileNameA(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameA failed");
    test_suspended_peb_teb(exe);
    test_actctx_section1();

    if (g_fail) {
        fprintf(stderr, "WAVE_Z_K32_PREEXIST_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_Z_K32_PREEXIST_1439 OK\n");
    return 0;
}
