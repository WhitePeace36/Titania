/*
 * Answers of native calls as recorded on Windows 11 26100 (win-26100-q1440). Arguments: the parts to run; none: those that need nothing.
 *   instr   the instrumentation callback of a 32-bit process (W17-12; sweep206 cb40.*, sweep215 cb32.*)
 *   rtl     Rtl functions that said success and did nothing (STUB-1; sweep310 rtl.*)
 *   procs   NtQuerySystemInformation 148 and 57 (SY-7; sweep238 who.class_148.*, sweep251 full.*, filtered.*)
 *   admin   a program started with a LUA_TOKEN token: every call that tells who is an administrator says the same, and what starts as an
 *           administrator from there is one (NTR-1; sweep251 filtered.*.LUA_TOKEN administrator=0)
 *   policy  the mitigation policies (W19-21; sweep240 policy.*)
 *   names   names and OBJECT_ATTRIBUTES of objects that are made and opened (W19-77, W19-53; sweep264 out.*, sweep272 out2.*)
 *   gap     a transaction opened by name while its last handle closes (HTB-8; TITANIA_TEST_HOOKS=1)
 *   msi     msiexec from there (needs msi.exe)
 *   order   who has seen the result of a request finds its packet (NT-1b)
 *   steam PID   GetProcessHandleCount of the Linux Steam client that a game is shown (SY-8)
 *   cost    instructions of opening a key (LOGC-36) and of what else was touched, under tests/step_count.py; to compare, no entry
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_id.h"
#include "own_exit.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
typedef struct { USHORT n, m; WCHAR *b; } Str;
typedef struct { ULONG len; HANDLE root; Str *name; ULONG at; void *sd, *qos; } Oa;
static HMODULE nt;
#define NT(name, ...) ((LONG (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(nt, name))
#define DEAD ((HANDLE)(ULONG_PTR)0xDEADBEEF)
#define X64 (sizeof(void *) == 8)
#define ST(x) ((LONG)0x##x)
static char self[MAX_PATH];

static void *jb[5];
static DWORD raised; static void *on_av_h;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    raised = e->ExceptionRecord->ExceptionCode;
    if (raised != 0xC0000005) return EXCEPTION_CONTINUE_SEARCH;
    __builtin_longjmp(jb, 1);
}
/* the exception a call raises, 0: none */
static __attribute__((noinline)) DWORD raises(LONG (*f)(void))
{
    raised = 0; on_av_h = AddVectoredExceptionHandler(1, on_av);
    if (!__builtin_setjmp(jb)) f();
    RemoveVectoredExceptionHandler(on_av_h);
    return raised;
}

/* ---- instr */
#ifndef _WIN64
/* as Windows calls it: ecx = where the program goes on, eax = the result of the call, the stack as there */
void seen(void *at, LONG status);
extern char callback[];
static volatile LONG cb_n, cb_busy, cb_in_ntdll, cb_status, cb_teb; static HMODULE cb_mod;
__attribute__((used)) void seen(void *at, LONG status)
{
    MEMORY_BASIC_INFORMATION m;
    if (cb_busy) return;
    cb_busy = 1;   /* the calls below come back through the callback too */
    if (VirtualQuery(at, &m, sizeof m) && m.AllocationBase == (void *)nt) cb_in_ntdll++;
    if (((ULONG *)NtCurrentTeb())[0x1B0 / 4] | ((ULONG *)NtCurrentTeb())[0x1B4 / 4] | ((ULONG *)NtCurrentTeb())[0x1B8 / 4]) cb_teb++;
    cb_status = status; cb_n++;
    cb_busy = 0;
}
__asm__(".globl _callback\n_callback:\n pushl %ecx\n pushl %eax\n pushl %edx\n pushfl\n pushl %eax\n pushl %ecx\n call _seen\n addl $8, %esp\n popfl\n popl %edx\n popl %eax\n popl %ecx\n jmp *%ecx\n");
static DWORD WINAPI cb_thread(void *arg) { (void)arg; NT("NtYieldExecution", void)(); return 7; }
#endif
static void instr(void)
{
#ifndef _WIN64
    LONG (WINAPI *set)(HANDLE, ULONG, void *, ULONG) = (void *)GetProcAddress(nt, "NtSetInformationProcess");
    HANDLE me = GetCurrentProcess(), ev = CreateEventW(NULL, TRUE, FALSE, NULL), t;
    void *in[8] = { callback }, *behind[8] = { 0, 0, callback, 0 }, *none[8] = { 0 };
    LONG st, was; ULONG i, prev = 0; DWORD code = 0;
    static const ULONG len[] = { 4, 8, 12, 16, 24, 32 };
    CHECK((st = set(me, 40, NULL, 4)) == ST(C0000005), "NULL: %08lx", st);
    CHECK((st = set(me, 40, NULL, 2)) == ST(C0000004), "NULL, length 2: %08lx", st);
    CHECK((st = set((HANDLE)0x1234, 40, in, 2)) == ST(C0000004), "bad handle, length 2: %08lx", st);
    CHECK((st = set((HANDLE)0x1234, 40, in, 4)) == ST(C0000008), "bad handle: %08lx", st);
    CHECK((st = set(me, 40, behind, 12)) == 0 && (st = set(me, 40, behind, 16)) == 0, "{0, 0, address}: %08lx", st);
    NT("NtYieldExecution", void)();
    CHECK(!cb_n, "{0, 0, address} set a callback");
    for (i = 0; i < 6; i++) {
        cb_n = cb_in_ntdll = 0; cb_status = 77;
        st = set(me, 40, in, len[i]); was = cb_n;
        CHECK(!st && was == 1 && cb_in_ntdll == 1 && !cb_status, "length %lu: %08lx, called %ld times, %ld from ntdll, eax %08lx", len[i], st, was, cb_in_ntdll, cb_status);
        cb_n = 0;
        st = NT("NtSetEvent", HANDLE, ULONG *)(ev, &prev);   /* the arguments are taken off the stack by the stub it goes on in */
        CHECK(!st && cb_n == 1, "NtSetEvent: %08lx, called %ld times", st, cb_n);
        st = NT("NtClose", HANDLE)((HANDLE)0x1234);
        CHECK(st == ST(C0000008) && cb_status == st, "NtClose: %08lx, eax %08lx", st, cb_status);
        CHECK(!(st = set(me, 40, none, len[i])), "taken away: %08lx", st);
        cb_n = 0; NT("NtYieldExecution", void)();
        CHECK(!cb_n, "called after it was taken away");
    }
    CHECK(!cb_teb, "the TEB's three fields are not 0");
    set(me, 40, in, 4); cb_n = 0;
    t = CreateThread(NULL, 0, cb_thread, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, 5000) && GetExitCodeThread(t, &code) && code == 7 && cb_n > 0, "in another thread: exit code %lu, called %ld times", code, cb_n);
    set(me, 40, none, 4);
    CloseHandle(t); CloseHandle(ev);
    CHECK((code = own_exit("callback")) == 0xC0000005, "{1, 0, address}: exit code %08lx", code);   /* cb32.callback.1_0_pointer.length_12 */
#endif
}

/* ---- rtl */
#define U1 ((ULONG)sizeof(void *))
#define U2 ((ULONG)(X64 ? 272 : 268))
typedef BOOLEAN (WINAPI *two_t)(DWORD, DWORD);
static LONG null_result(void) { return NT("RtlIsPartialPlaceholderFileHandle", HANDLE, BOOLEAN *)(GetStdHandle(STD_OUTPUT_HANDLE), NULL); }
static LONG null_record(void) { return NT("RtlReportException", void *, void *, ULONG)(NULL, NULL, 0); }
static void rtl(void)
{
    LONG (WINAPI *mods)(ULONG *, ULONG, void *) = (void *)GetProcAddress(nt, "RtlQueryModuleInformation");
    static const ULONG bad[] = { X64 ? 268 : 8, 276, 100, X64 ? 268 : 264 };
    static const DWORD attr[] = { 0, 0x20, 0x400, 0x400400, 0x40400, 0x401400, 0x1400, 0x500400, 0x400000 }, tag[] = { 0, 0x9000001A, 0x9000101A, 0x9000F01A, 0xA000000C, 0x8000001E, 0x9000001B };
    static const ULONG boot[] = { 4, 4, 1, 1, 1, 1, 1, 0x20, 1, 1, 4, 4, 4, 0x14, 0x40, 1, 0x20, 4, 0xC };
    static BYTE b[200000]; ULONG n, k, i, j, unit; LONG st; BOOLEAN r; HANDLE h, ev = CreateEventW(NULL, FALSE, FALSE, NULL); char path[MAX_PATH];
    EXCEPTION_RECORD er = { .ExceptionCode = 0xE0001440 }; CONTEXT c = { .ContextFlags = CONTEXT_FULL };
    for (i = 0; i < 4; i++) { n = 0; CHECK((st = mods(&n, bad[i], NULL)) == ST(C00000F0) && !n, "unit %lu: %08lx %lu", bad[i], st, n); }
    for (k = 0; k < 2; k++) {
        unit = k ? U2 : U1; n = 0;
        CHECK(!(st = mods(&n, unit, NULL)) && n && n % unit == 0 && n <= sizeof b, "unit %lu: %08lx, length %lu", unit, st, n);
        j = n; n -= unit;
        CHECK((st = mods(&n, unit, b)) == ST(C0000023) && n == j, "unit %lu, short: %08lx, length %lu of %lu", unit, st, n, j);
        CHECK(!(st = mods(&n, unit, b)) && n == j, "unit %lu: %08lx, length %lu of %lu", unit, st, n, j);
        /* the kernel's modules, as NtQuerySystemInformation 11 says (sweep310: neither ntdll nor the program comes first) */
        {
            static BYTE m[300000]; const ULONG head = sizeof(void *), size = 24 - (X64 ? 0 : 12) + 16 + 256; ULONG got;
            CHECK((st = NT("NtQuerySystemInformation", int, void *, ULONG, ULONG *)(11, m, sizeof m, &got)) == 0 && *(ULONG *)m * unit == n, "class 11: %08lx, %lu modules, %lu bytes", st, *(ULONG *)m, n);
            for (i = 0; i < *(ULONG *)m && i * unit < n; i++) {
                BYTE *e = m + head + i * size, *o = b + i * unit;
                CHECK(*(void **)o == *(void **)(e + 2 * sizeof(void *)), "module %lu: base", i);
                if (k) CHECK(*(ULONG *)(o + U1) == *(ULONG *)(e + 3 * sizeof(void *)) && *(USHORT *)(o + U1 + 4) == *(USHORT *)(e + size - 258) && !strcmp((char *)o + U1 + 6, (char *)e + size - 256), "module %lu: %s, %s", i, (char *)o + U1 + 6, (char *)e + size - 256);
            }
        }
    }
    GetTempPathA(MAX_PATH, path); strcat(path, "nta_ph");
    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
#define PART(h) (r = 0x77, NT("RtlIsPartialPlaceholderFileHandle", HANDLE, BOOLEAN *)(h, &r))
    CHECK((st = PART(h)) == 0 && r == 0, "file: %08lx %x", st, r);
    CHECK((st = PART(ev)) == ST(C0000024) && r == 0x77, "event: %08lx %x", st, r);
    CHECK((st = PART((HANDLE)0x1234)) == ST(C0000008) && r == 0x77, "1234h: %08lx %x", st, r);
    CHECK(raises(null_result) == 0xC0000005, "NULL for the result: %08lx", raised);
    CloseHandle(h);
    for (i = 0; i < 9; i++) for (j = 0; j < 7; j++) {
        BOOLEAN p = ((two_t)(void *)GetProcAddress(nt, "RtlIsPartialPlaceholder"))(attr[i], tag[j]), cl = ((two_t)(void *)GetProcAddress(nt, "RtlIsCloudFilesPlaceholder"))(attr[i], tag[j]);
        CHECK(p == ((attr[i] & 0x440000) != 0), "RtlIsPartialPlaceholder(%lx, %lx) %x", attr[i], tag[j], p);
        CHECK(cl == ((attr[i] & 0x400) && j >= 1 && j <= 3), "RtlIsCloudFilesPlaceholder(%lx, %lx) %x", attr[i], tag[j], cl);
    }
    for (i = 0; i < 2; i++) CHECK((st = NT("RtlLockCurrentThread", void)()) == ST(C00000A1), "lock %08lx", st);
    for (i = 0; i < 3; i++) CHECK((st = NT("RtlUnlockCurrentThread", void)()) == ST(C000002A), "unlock %08lx", st);
#define LOCK(p) NT("RtlLockModuleSection", void *)(p)
#define UNLOCK(p) NT("RtlUnlockModuleSection", void *)(p)
    CHECK((st = LOCK((void *)rtl)) == 0 && (st = UNLOCK((void *)rtl)) == 0, "own code: %08lx", st);
    CHECK((st = LOCK(NULL)) == ST(C0000225) && (st = UNLOCK(NULL)) == ST(C000002A), "NULL: %08lx", st);
    CHECK((st = LOCK((void *)0x1000)) == ST(C0000225) && (st = UNLOCK((void *)0x1000)) == ST(C000002A), "1000h: %08lx", st);
    CHECK((st = NT("RtlReportSilentProcessExit", HANDLE, LONG)(GetCurrentProcess(), 5)) == 0, "%08lx", st);
    CHECK((st = NT("RtlReportSilentProcessExit", HANDLE, LONG)((HANDLE)0x1234, 5)) == ST(C0000008), "%08lx", st);
    CHECK((st = NT("RtlReportException", void *, void *, ULONG)(&er, &c, 0)) == 0, "%08lx", st);
    CHECK(raises(null_record) == 0xC0000005, "RtlReportException(NULL): %08lx", raised);
#define BOOT(k, len) (n = 0x77, NT("RtlGetSystemBootStatus", int, void *, ULONG, ULONG *)(k, b, len, &n))
    for (i = 0; i < 24; i++) {
        st = BOOT(i, 64);
        CHECK(X64 && i < 19 ? !st && n == boot[i] : st == ST(C000000D) && n == 0x77, "boot status %lu: %08lx %lx", i, st, n);
    }
    st = BOOT(0, 1);
    CHECK(st == (X64 ? ST(C0000023) : ST(C000000D)) && n == 0x77, "boot status 0, one byte: %08lx %lx", st, n);
    CloseHandle(ev);
}

/* ---- procs */
typedef LONG (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
#define P_ID (X64 ? 0x50 : 0x44)
#define P_NAME (X64 ? 0x40 : 0x3C)
#define P_HEAD (X64 ? 0x100 : 0xB8)
#define P_THREAD (X64 ? 0x88 : 0x60)
static void procs(void)
{
    qsi_t q = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation"); int c; ULONG n, got; LONG st;
    HANDLE tok, lua = NULL, imp = NULL;
    for (c = 0; c < 2; c++) {
        const int cls = c ? 148 : 57, ext = X64 ? 0x170 : 0xD8; BYTE *b, *p; int own = 0, sys = 0;
        n = 0x1440; st = q(cls, NULL, 0, &n);
        if (!X64 && c) { CHECK(st == ST(C0000003) && n == 0x1440, "class 148: %08lx %lx", st, n); continue; }
        CHECK(st == ST(C0000004) && n > 0x100, "class %d: %08lx, length %lu", cls, st, n);
        n += 0x10000; b = calloc(1, n);
        CHECK((st = q(cls, b, n, &got)) == 0 && got <= n, "class %d: %08lx %lu", cls, st, got);
        if (st) { free(b); continue; }
        for (p = b;; p += *(ULONG *)p) {
            const ULONG id = (ULONG)*(ULONG_PTR *)(p + P_ID), next = *(ULONG *)p, behind = P_HEAD + *(ULONG *)(p + 4) * P_THREAD;
            const USHORT len = *(USHORT *)(p + 0x38), max = *(USHORT *)(p + 0x3A); BYTE *name = *(BYTE **)(p + P_NAME); BYTE *e = p + behind;
            const ULONG sid = c ? (8u + 4u * e[ext + 1] + 7) & ~7u : 0;
            CHECK(!next || next == behind + ext + sid + max, "class %d, process %lu: next entry %lu behind the threads", cls, id, next - behind);
            if (len) CHECK(name == e + ext + sid && max == ((len + 2 + 7) & ~7), "class %d, process %lu: name %ld behind the threads, length %u of %u", cls, id, (long)(name - e), len, max);
            if (X64) CHECK(*(ULONG *)(e + 0x34) == (c ? 0x170u : 0) && *(ULONG *)(e + 0x38) == 0, "class %d, process %lu: offset of the SID %lx", cls, id, *(ULONG *)(e + 0x34));
            if (id == GetCurrentProcessId()) {
                WCHAR *w = (WCHAR *)name; BYTE user[100]; DWORD k;
                own++;
                CHECK(c ? !_wcsnicmp(w, L"\\Device\\", 8) : !wcschr(w, '\\'), "class %d: own name %ls", cls, w);
                CHECK(len > 40 && !_wcsicmp(w + len / 2 - 24, L"test_nt_answers_1440.exe"), "class %d: own name %ls", cls, w);
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok); GetTokenInformation(tok, TokenUser, user, sizeof user, &k); CloseHandle(tok);
                if (c) CHECK(EqualSid(*(PSID *)user, e + ext), "own SID");
                CHECK(*(ULONG *)(e + 0x30) == 0, "own flags %lx", *(ULONG *)(e + 0x30));
            }
            if (id == 4) {
                static const BYTE local_system[] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
                sys++;
                CHECK(*(ULONG *)(e + ext - 8) == 1, "System's sequence number %lu", *(ULONG *)(e + ext - 8));
                CHECK(*(ULONG *)(e + 0x30) == 2, "System's flags %lx", *(ULONG *)(e + 0x30));
                CHECK(len == 12 && !memcmp(name, L"System", 14), "class %d: name of process 4", cls);
                if (c) CHECK(!memcmp(e + ext, local_system, 12), "System's SID");
            }
            if (!next) break;
        }
        CHECK(own == 1 && sys == 1, "class %d: own process %d times, System %d times", cls, own, sys);
        free(b);
    }
    if (!X64) return;
    /* without an enabled Administrators group: C0000022 for class 148, ReturnLength 0; class 57 answers */
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok);
    CHECK(CreateRestrictedToken(tok, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &lua) && DuplicateTokenEx(lua, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp) && SetThreadToken(NULL, imp), "LUA token: %lu", GetLastError());
    n = 0x1440; st = q(148, NULL, 0, &n); got = 0x1440;
    CHECK(st == ST(C0000022) && n == 0, "class 148 with a LUA token: %08lx %lx", st, n);
    st = q(57, NULL, 0, &got);
    CHECK(st == ST(C0000004) && got > 0x100, "class 57 with a LUA token: %08lx %lx", st, got);
    SetThreadToken(NULL, NULL); CloseHandle(imp); CloseHandle(lua); CloseHandle(tok);
}

/* ---- admin */
static HANDLE child(const char *args, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 60]; STARTUPINFOA si = { .cb = sizeof si };
    sprintf(cmd, "\"%s\" %s", self, args);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi), "%s: %lu", args, GetLastError());
    return pi->hProcess;
}
/* bit by bit: the token's membership, IsUserAnAdmin, IsNTAdmin, SHTestTokenMembership, a new key in HKLM, every right to the service manager */
static int admin_state(void)
{
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof sid; BOOL in = FALSE; HKEY k; SC_HANDLE m; int is;
    HMODULE shell = LoadLibraryA("shell32"), pack = LoadLibraryA("advpack");
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n); CheckTokenMembership(NULL, sid, &in);
    is = !!in | !!((BOOL (WINAPI *)(void))(void *)GetProcAddress(shell, "IsUserAnAdmin"))() << 1 | !!((BOOL (WINAPI *)(DWORD, DWORD *))(void *)GetProcAddress(pack, "IsNTAdmin"))(0, NULL) << 2 |
         !!((BOOL (WINAPI *)(HANDLE, ULONG))(void *)GetProcAddress(shell, "SHTestTokenMembership"))(NULL, 544) << 3;
    if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\nta_admin", 0, NULL, REG_OPTION_VOLATILE, KEY_WRITE, NULL, &k, NULL)) { is |= 0x10; RegCloseKey(k); }
    if ((m = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS))) { is |= 0x20; CloseServiceHandle(m); }
    return is;
}
#define ADMIN 0x3F
static DWORD exit_of(HANDLE p) { DWORD code = 0xBAD; CHECK(!WaitForSingleObject(p, 20000) && GetExitCodeProcess(p, &code), "it does not end"); CloseHandle(p); return code; }
static DWORD by_shell(const char *verb)
{
    SHELLEXECUTEINFOA e = { .cbSize = sizeof e, .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI, .lpVerb = verb, .lpFile = self, .lpParameters = "state" };
    BOOL (WINAPI *run)(SHELLEXECUTEINFOA *) = (void *)GetProcAddress(LoadLibraryA("shell32"), "ShellExecuteExA");
    CHECK(run(&e) && e.hProcess, "%s: %lu", verb, GetLastError());
    return e.hProcess ? exit_of(e.hProcess) : 0xBAD;
}
/* kind 0: LUA_TOKEN alone; 1: at medium integrity too; 2: Administrators disabled by the caller. The last two were never more than they are */
static int admin_child(int kind)
{
    const DWORD wish = kind ? 0 : ADMIN; DWORD is = admin_state();
    CHECK(!is, "kind %d: %lx", kind, is);
    CHECK((is = own_exit("state")) == 0, "kind %d, a child: %lx", kind, is);
    CHECK((is = by_shell("runas")) == ADMIN, "kind %d, runas: %lx", kind, is);
    SetEnvironmentVariableA("__COMPAT_LAYER", "RunAsAdmin");   /* as requireAdministrator in the manifest */
    CHECK((is = by_shell("open")) == wish, "kind %d, a program that wants to be an administrator: %lx", kind, is);
    SetEnvironmentVariableA("__COMPAT_LAYER", NULL);
    return fails;
}
static void admin(void)
{
    HANDLE tok, lua; int k; DWORD is = admin_state();
    CHECK(is == ADMIN, "%lx", is);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok), "%lu", GetLastError());
    for (k = 0; k < 3; k++) {
        BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof sid; SID_AND_ATTRIBUTES off = { sid, 0 }; char cmd[MAX_PATH + 60]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n);
        CHECK(CreateRestrictedToken(tok, k == 2 ? 0 : 4 /* LUA_TOKEN */, k == 2, &off, 0, NULL, 0, NULL, &lua), "%lu", GetLastError());
        if (k == 1) {
            TOKEN_MANDATORY_LABEL l = { { sid, SE_GROUP_INTEGRITY } }; n = sizeof sid; CreateWellKnownSid(WinMediumLabelSid, NULL, sid, &n);
            CHECK(SetTokenInformation(lua, TokenIntegrityLevel, &l, sizeof l + n), "%lu", GetLastError());
        }
        sprintf(cmd, "\"%s\" lua %d", self, k);
        CHECK(CreateProcessAsUserA(lua, NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%lu", GetLastError());
        CloseHandle(pi.hThread); CHECK((is = exit_of(pi.hProcess)) == 0, "kind %d: %lu wrong", k, is);
        CloseHandle(lua);
    }
    CloseHandle(tok); RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\nta_admin");
}

/* --- the builtin msiexec started from such a program is an administrator all the same (msi.exe asks in a custom action) */
static void msi(void)
{
    HANDLE tok, lua; char cmd[] = "msi.exe msiexecuac"; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi = { 0 }; DWORD is;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok) && CreateRestrictedToken(tok, 4, 0, NULL, 0, NULL, 0, NULL, &lua), "%lu", GetLastError());
    CHECK(CreateProcessAsUserA(lua, NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%lu", GetLastError());
    CloseHandle(pi.hThread); CHECK((is = exit_of(pi.hProcess)) == 0, "exit code %lu", is);
    CloseHandle(lua); CloseHandle(tok);
}

/* ---- policy: what SetProcessMitigationPolicy says to each value and what is read back; '-': the last error, '+': taken */
static BOOL (WINAPI *get_pol)(HANDLE, int, void *, SIZE_T), (WINAPI *set_pol)(int, void *, SIZE_T);
static const ULONG pol_flags[] = { 0, 1, 2, 4, 8, 0x10, 3, 0x80000000 };
#define E5 -5
#define E50 -50
#define E87 -87
#define DEP_E (X64 ? E50 : E87)
#define A5 (X64 ? 5 : 1)
static const struct { int p; const char *n; ULONG before; int r[8]; } pol[] = {   /* r: the value read back, or minus the error */
    { 0, "DEP", 3, { X64 ? E50 : E5, DEP_E, DEP_E, DEP_E, DEP_E, DEP_E, DEP_E, DEP_E } },
    { 1, "ASLR", A5, { E5, A5, E5, E5, E5, E87, A5 | 3, E87 } },
    { 2, "DynamicCode", 0, { 0, 1, E87, E87, 8, E87, 3, E87 } },
    { 3, "StrictHandleCheck", 0, { 0, E87, E87, E87, E87, E87, 3, E87 } },
    { 4, "SystemCallDisable", 0, { 0, 1, 2, 4, 8, E87, 1, E87 } },
    { 6, "ExtensionPointDisable", 0, { 0, 1, E87, E87, E87, E87, E87, E87 } },
    { 7, "ControlFlowGuard", 0, { E5, E5, E5, E5, E50, E50, E5, E87 } },
    { 8, "Signature", 0, { 0, 5, E5, 4, 0xC, 0x14, E87, E87 } },
    { 9, "FontDisable", 0, { 0, 1, 2, E87, E87, E87, 1, E87 } },
    { 10, "ImageLoad", 0, { 0, 1, 2, 4, 8, 0x10, 3, E87 } },
    { 12, "PayloadRestriction", 0, { E87, E87, E87, E87, E87, E87, E87, E87 } },
    { 13, "ChildProcess", 0, { 0, 1, 2, E87, E87, E87, 1, E87 } },
    { 14, "SideChannelIsolation", 0, { 0, 1, 2, 4, 8, 0x10, 3, E87 } },
    { 15, "UserShadowStack", 0x100, { E5, E5, E5, E5, E5, E5, E5, E87 } },
    { 16, "RedirectionTrust", 0, { 0, 1, 2, E87, E87, E87, 1, E87 } },
    { 17, "UserPointerAuth", 0, { E87, E87, E87, E87, E87, E87, E87, E87 } },
    { 18, "SEHOP", 1, { E87, E87, E87, E87, E87, E87, E87, E87 } },
};
static void policy_resolve(void)
{
    get_pol = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "GetProcessMitigationPolicy"); set_pol = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "SetProcessMitigationPolicy");
}
static int policy_value(int f)   /* one value in a process of its own: what is on stays on */
{
    policy_resolve();
    for (int i = 0; i < (int)(sizeof pol / sizeof *pol); i++) {
        ULONG v[2] = { 0, 0 }, after[2] = { 0, 0 }, want = pol[i].r[f] >= 0 ? (ULONG)pol[i].r[f] : pol[i].before; const SIZE_T len = pol[i].p ? 4 : 8; BOOL ok; DWORD e;
        const DWORD error = pol[i].r[f] >= 0 ? 0 : (DWORD)-pol[i].r[f];
        if (pol[i].p != 17) { CHECK(get_pol(GetCurrentProcess(), pol[i].p, v, len) && v[0] == pol[i].before, "%s before: %lx", pol[i].n, v[0]); }
        v[0] = pol_flags[f]; SetLastError(0);
        ok = set_pol(pol[i].p, v, len); e = GetLastError();
        CHECK(ok == !error && e == error, "%s, %lx: %d, error %lu instead of %lu", pol[i].n, pol_flags[f], ok, e, error);
        if (pol[i].p != 17) { CHECK(get_pol(GetCurrentProcess(), pol[i].p, after, len) && after[0] == want, "%s, %lx: read back %lx instead of %lx", pol[i].n, pol_flags[f], after[0], want); }
    }
    return fails;
}
/* the audit bit, then on: nothing is cleared, so it is taken (NTR-2; not recorded, as before) */
static int policy_audit(void)
{
    static const int p[] = { 4, 9, 13, 16 };
    policy_resolve();
    for (int i = 0; i < 4; i++) {
        ULONG v = 2; CHECK(set_pol(p[i], &v, 4), "policy %d, 2: %lu", p[i], GetLastError());
        v = 3; CHECK(set_pol(p[i], &v, 4), "policy %d, 2, then 3: %lu", p[i], GetLastError());
        v = 2; CHECK(!set_pol(p[i], &v, 4) && GetLastError() == 5, "policy %d, 2, 3, then 2: %lu", p[i], GetLastError());
    }
    return fails;
}
static void policy(void)
{
    static const int len[] = { 0, 3, 12 }; static const int by[] = { 2, 3, 0 };
    PROCESS_INFORMATION pi[8]; HANDLE h[8]; DWORD64 m[2] = { 1, 1 }; DWORD e, code; int i, k; ULONG v[4] = { 0 }; char a[20];
    policy_resolve();
    CHECK(get_pol(GetCurrentProcess(), 5, m, 16) && m[0] == 0x3333333333333303ull && m[1] == 0x0333333333333330ull, "mask %llx %llx", m[0], m[1]);
    m[0] = 1; CHECK(get_pol(GetCurrentProcess(), 5, m, 8) && m[0] == 0x3333333333333303ull, "mask %llx", m[0]);
    CHECK(!get_pol(GetCurrentProcess(), 17, v, 4) && (e = GetLastError()) == 50, "UserPointerAuth: %lu", GetLastError());
    for (i = 19; i < 100; i += i == 20 ? 79 : 1) {
        CHECK(!get_pol(GetCurrentProcess(), i, v, 4) && GetLastError() == 87, "get %d: %lu", i, GetLastError());
        if (i == 19) CHECK(!set_pol(i, v, 4) && GetLastError() == 87, "set %d: %lu", i, GetLastError());
    }
    for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) CHECK(!set_pol(by[i], v, len[k]) && GetLastError() == (by[i] || !X64 ? 87u : 50u), "policy %d, length %d: %lu", by[i], len[k], GetLastError());
    v[0] = 18; v[1] = 0; k = (int)NT("NtSetInformationProcess", HANDLE, ULONG, void *, ULONG)(GetCurrentProcess(), 52, v, 8); CHECK(k == ST(C00000BB), "class 52, SEHOP: %08x", (unsigned)k);
    for (i = 0; i < 8; i++) { sprintf(a, "value %d", i); h[i] = child(a, &pi[i]); }
    CHECK(WaitForMultipleObjects(8, h, TRUE, 15000) == 0, "the children do not end");
    for (i = 0; i < 8; i++) { GetExitCodeProcess(h[i], &code); CHECK(!code, "value %lx: %lu wrong", pol_flags[i], code); CloseHandle(h[i]); CloseHandle(pi[i].hThread); }
    CHECK(!(code = own_exit("audit")), "2, then 3: %lu wrong", code);
}

/* ---- names. Each word: the status and what the handle variable (DEADBEEF before) holds: k kept, z zero, h a handle */
enum { EVENT, MUTANT, SEMA, TIMER, DIROBJ, LINK, SECTION, KEYED, IOC, JOB, DBG, WCP, KINDS };
static const char *const kn[] = { "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer", "NtCreateDirectoryObject", "NtCreateSymbolicLinkObject", "NtCreateSection", "NtCreateKeyedEvent", "NtCreateIoCompletion", "NtCreateJobObject", "NtCreateDebugObject", "NtCreateWaitCompletionPacket" };
static const char *const on[] = { "NtOpenEvent", "NtOpenMutant", "NtOpenSemaphore", "NtOpenTimer", "NtOpenDirectoryObject", "NtOpenSymbolicLinkObject", "NtOpenSection", "NtOpenKeyedEvent", "NtOpenIoCompletion", "NtOpenJobObject" };
static const char *const new1_is[] = { "free name", "name exists", "name exists, OPENIF", "name of another type", "name of another type, OPENIF", "directory not there", "name exists with an empty DACL", "name exists with an empty DACL, OPENIF", "in a directory with an empty DACL", "no backslash in front", "Length 0", "Length too long", "empty name", "Attributes 80000000", "name is a directory" };
static const char *const new2_is[] = { "two backslashes in front", "name at an odd address", "name at 1000h", "UNICODE_STRING at 1000h", "odd Length", "OBJECT_ATTRIBUTES at 1000h", "OBJECT_ATTRIBUTES at an odd address", "RootDirectory 1440h", "RootDirectory is an event", "descriptor at 1000h", "descriptor of zeros", "Length greater than MaximumLength" };
static const char *const open_is[] = { "name not there", "directory not there", "name of another type", "denied", "empty name", "no name", "two backslashes in front", "name at 1000h", "RootDirectory 1440h", "Length 0" };
static const char *const new1_says[] = {
#ifdef _WIN64
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateEvent */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateMutant */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateSemaphore */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateTimer */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dk C0000035z",   /* NtCreateDirectoryObject */
    "00000000h C0000035k 00000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateSymbolicLinkObject */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateSection */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dz C000000Dz 00000000h C000000Dz C0000024z",   /* NtCreateKeyedEvent */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateIoCompletion */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dz C000000Dz 00000000h C000000Dz C0000024z",   /* NtCreateJobObject */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dz C000000Dz 00000000h C000000Dz C0000024z",   /* NtCreateDebugObject */
    "00000000h C0000035k 40000000h C0000024k C0000024k C000003Ak C0000035k C0000022k C0000022k C000003Bk C000000Dk C000000Dk 00000000h C000000Dk C0000024k",   /* NtCreateWaitCompletionPacket */
#else
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateEvent */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateMutant */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateSemaphore */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateTimer */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000035z",   /* NtCreateDirectoryObject */
    "00000000h C0000035z 00000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateSymbolicLinkObject */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateSection */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateKeyedEvent */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateIoCompletion */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateJobObject */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateDebugObject */
    "00000000h C0000035z 40000000h C0000024z C0000024z C000003Az C0000035z C0000022z C0000022z C000003Bz C000000Dk C000000Dk 00000000h C000000Dz C0000024z",   /* NtCreateWaitCompletionPacket */
#endif
};
static const char *const new2_says[] = {
#ifdef _WIN64
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateEvent */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateMutant */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateSemaphore */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateTimer */
    "C0000033z 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008z C0000024z C0000005k C0000058k 00000000h",   /* NtCreateDirectoryObject */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateSymbolicLinkObject */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateSection */
    "C0000033z 80000002z C0000005z C0000005z C0000033z C0000005z 80000002z C0000008z C0000024z C0000005z C0000058z 00000000h",   /* NtCreateKeyedEvent */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateIoCompletion */
    "C0000033z 80000002z C0000005z C0000005z C0000033z C0000005z 80000002z C0000008z C0000024z C0000005z C0000058z 00000000h",   /* NtCreateJobObject */
    "C0000033z 80000002z C0000005z C0000005z C0000033z C0000005z 80000002z C0000008z C0000024z C0000005z C0000058z 00000000h",   /* NtCreateDebugObject */
    "C0000033k 80000002k C0000005k C0000005k C0000033k C0000005k 80000002k C0000008k C0000024k C0000005k C0000058k 00000000h",   /* NtCreateWaitCompletionPacket */
#else
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateEvent */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateMutant */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateSemaphore */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateTimer */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateDirectoryObject */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateSymbolicLinkObject */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateSection */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateKeyedEvent */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateIoCompletion */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateJobObject */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateDebugObject */
    "C0000033z 80000002z C0000005k C0000005k C0000033z C0000005k 00000000h C0000008z C0000024z C0000005k C0000058z 00000000h",   /* NtCreateWaitCompletionPacket */
#endif
};
static const char *const open_says[] = {
#ifdef _WIN64
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenEvent */
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenMutant */
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenSemaphore */
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenTimer */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005z C0000008z C000000Dz",   /* NtOpenDirectoryObject */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005z C0000008z C000000Dz",   /* NtOpenSymbolicLinkObject */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005z C0000008z C000000Dz",   /* NtOpenSection */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005z C0000008z C000000Dz",   /* NtOpenKeyedEvent */
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenIoCompletion */
    "C0000034k C000003Ak C0000024k C0000022k C000003Bk C000003Bk C0000033k C0000005k C0000008k C000000Dk",   /* NtOpenJobObject */
#else
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenEvent */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenMutant */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenSemaphore */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenTimer */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenDirectoryObject */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenSymbolicLinkObject */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenSection */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenKeyedEvent */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenIoCompletion */
    "C0000034z C000003Az C0000024z C0000022z C000003Bz C000003Bz C0000033z C0000005k C0000008z C000000Dk",   /* NtOpenJobObject */
#endif
};
static LONG make(int k, HANDLE *h, Oa *oa)
{
    LARGE_INTEGER z = { .QuadPart = 0x1000 }; Str to = { 26, 26, (WCHAR *)L"\\nta_nowhere_" };
    switch (k) {
    case SECTION: return NT(kn[k], HANDLE *, DWORD, Oa *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(h, GENERIC_ALL, oa, &z, PAGE_READONLY, SEC_COMMIT, NULL);
    case EVENT: case SEMA: return NT(kn[k], HANDLE *, DWORD, Oa *, LONG, LONG)(h, GENERIC_ALL, oa, 0, 1);
    case MUTANT: case TIMER: case KEYED: case IOC: case DBG: return NT(kn[k], HANDLE *, DWORD, Oa *, ULONG)(h, GENERIC_ALL, oa, 0);
    case LINK: return NT(kn[k], HANDLE *, DWORD, Oa *, Str *)(h, GENERIC_ALL, oa, &to);
    default: return NT(kn[k], HANDLE *, DWORD, Oa *)(h, GENERIC_ALL, oa);
    }
}
static void says(const char *table, int i, const char *call, const char *what, LONG st, HANDLE h)
{
    char got[20], want[20];
    sprintf(got, "%08lX%c", st, h == DEAD ? 'k' : !h ? 'z' : st < 0 ? '?' : 'h');
    memcpy(want, table + 10 * i, 9); want[9] = 0;
    CHECK(!strcmp(got, want), "%s, %s: %s, Windows %s", call, what, got, want);
    if (st >= 0 && h && h != DEAD) CloseHandle(h);
}
static void names(void)
{
    static WCHAR raw[90]; static BYTE odd[sizeof(Oa) + 1], zero[64]; BYTE *p1 = (BYTE *)raw + 1; WCHAR base[80], nm[2][160]; DWORD sid = 0; int k, i; SECURITY_DESCRIPTOR sd; ACL acl; Str s;
    const HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    if (sid) wsprintfW(base, L"\\Sessions\\%lu\\BaseNamedObjects", sid); else wcscpy(base, L"\\BaseNamedObjects");
    InitializeSecurityDescriptor(&sd, 1); InitializeAcl(&acl, sizeof acl, 2); SetSecurityDescriptorDacl(&sd, TRUE, &acl, FALSE);
    for (k = 0; k < KINDS; k++) for (i = 0; i < 15; i++) {
        HANDLE h = DEAD, h1 = NULL; LONG st = 0; Oa oa = { sizeof oa, NULL, &s, 0x40, NULL, NULL }; const WCHAR *n = nm[0];
        wsprintfW(nm[0], L"%s\\nta_a_%d_%d", base, k, i); s.b = nm[0]; s.n = s.m = (USHORT)(wcslen(n) * 2);
        if (i >= 6 && i <= 8) oa.sd = &sd;
        if (i == 1 || i == 2 || i == 6 || i == 7) st = make(k, &h1, &oa);
        if (i == 3 || i == 4) st = make(k == EVENT ? MUTANT : EVENT, &h1, &oa);
        if (i == 8) st = make(DIROBJ, &h1, &oa);
        CHECK(st == 0, "%s, %s: the first object %08lx", kn[k], new1_is[i], st);
        oa.sd = NULL;
        if (i == 2 || i == 4 || i == 7) oa.at |= 0x80;
        if (i == 5 || i == 8) { wsprintfW(nm[1], L"%s\\x", nm[0]); n = nm[1]; }
        if (i == 9) n = L"nta_name";
        if (i == 10) oa.len = 0;
        if (i == 11) oa.len += 8;
        if (i == 12) n = L"";
        if (i == 13) oa.at |= 0x80000000;
        if (i == 14) n = base;
        s.b = (WCHAR *)n; s.n = s.m = (USHORT)(wcslen(n) * 2);
        st = make(k, &h, &oa);
        says(new1_says[k], i, kn[k], new1_is[i], st, h);
        if (h1) CloseHandle(h1);
    }
    for (k = 0; k < KINDS; k++) for (i = 0; i < 12; i++) {
        HANDLE h = DEAD; Oa oa = { sizeof oa, NULL, &s, 0x40, NULL, NULL }, *po = &oa; LONG st;
        wsprintfW(nm[0], L"%s\\nta_b_%d_%d", base, k, i); s.b = nm[0];
        if (i == 0) wcscpy(nm[0], L"\\\\x");
        s.n = s.m = (USHORT)(wcslen(nm[0]) * 2);
        if (i == 1) { memcpy(p1, nm[0], s.n + 2); s.b = (WCHAR *)p1; }
        if (i == 2) s.b = (WCHAR *)0x1000;
        if (i == 3) oa.name = (Str *)0x1000;
        if (i == 4) s.n--;
        if (i == 5) po = (Oa *)0x1000;
        if (i == 6) { memcpy(odd + 1, &oa, sizeof oa); po = (Oa *)(odd + 1); }
        if (i == 7) oa.root = (HANDLE)(ULONG_PTR)0x1440;
        if (i == 8) oa.root = ev;
        if (i == 7 || i == 8) { s.b = (WCHAR *)L"x"; s.n = s.m = 2; }
        if (i == 9) oa.sd = (void *)0x1000;
        if (i == 10) oa.sd = zero;
        if (i == 11) s.m = 4;
        st = make(k, &h, po);
        says(new2_says[k], i, kn[k], new2_is[i], st, h);
    }
    for (k = 0; k < 10; k++) for (i = 0; i < 10; i++) {
        HANDLE h = DEAD, h1 = NULL; LONG st; Oa oa = { sizeof oa, NULL, &s, 0x40, NULL, NULL };
        wsprintfW(nm[0], i == 1 ? L"%s\\nta_o_%d_%d\\x" : L"%s\\nta_o_%d_%d", base, k, i); s.b = nm[0]; s.n = s.m = (USHORT)(wcslen(nm[0]) * 2);
        if (i == 3) oa.sd = &sd;
        if (i == 2 || i == 3) { st = make(i == 3 ? k : k == EVENT ? MUTANT : EVENT, &h1, &oa); CHECK(st == 0, "%s, %s: the object %08lx", on[k], open_is[i], st); }
        oa.sd = NULL;
        if (i == 4) s.n = 0;
        if (i == 5) oa.name = NULL;
        if (i == 6) { wcscpy(nm[0], L"\\\\x"); s.n = s.m = 6; }
        if (i == 7) s.b = (WCHAR *)0x1000;
        if (i == 8) { oa.root = (HANDLE)(ULONG_PTR)0x1440; s.b = (WCHAR *)L"x"; s.n = s.m = 2; }
        if (i == 9) oa.len = 0;
        st = NT(on[k], HANDLE *, DWORD, Oa *)(&h, GENERIC_READ, &oa);
        says(open_says[k], i, on[k], open_is[i], st, h);
        if (h1) CloseHandle(h1);
    }
    CloseHandle(ev);
}

/* ---- gap */
static Oa tx_oa; static Str tx_name = { 58, 58, (WCHAR *)L"\\BaseNamedObjects\\nta-gap-tran" };
static volatile LONG gap_state; static HANDLE gap_h; static LONG gap_st;
static LONG tx_open(HANDLE *h) { return NT("NtOpenTransaction", HANDLE *, DWORD, Oa *, GUID *, HANDLE)(h, 0x1F003F, &tx_oa, NULL, NULL); }
static LONG tx_make(HANDLE *h) { return NT("NtCreateTransaction", HANDLE *, DWORD, Oa *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, Str *)(h, 0x1F003F, &tx_oa, NULL, NULL, 0, 0, 0, NULL, NULL); }
static DWORD WINAPI gap_thread(void *a) { (void)a; gap_st = tx_open(&gap_h); return 0; }
static void gap(void)
{
    BOOL (WINAPI *arm)(volatile LONG *) = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaTestNamedGap");
    HANDLE first = NULL, t, again = NULL; LONG st;
    tx_name.n = tx_name.m = (USHORT)(wcslen(tx_name.b) * 2);
    tx_oa = (Oa){ sizeof tx_oa, NULL, &tx_name, 0x40, NULL, NULL };
    CHECK((st = tx_make(&first)) == 0, "%08lx", st);
    CHECK(arm && arm(&gap_state), "needs TITANIA_TEST_HOOKS=1");
    t = CreateThread(NULL, 0, gap_thread, NULL, 0, NULL);
    while (gap_state != 1 && WaitForSingleObject(t, 1)) {}
    CHECK(gap_state == 1, "the opener never stood between the name and its handle: the handle is not counted there");
    CloseHandle(first);   /* the last handle there is */
    gap_state = 2;
    CHECK(!WaitForSingleObject(t, 5000) && !gap_st, "%08lx", gap_st);
    CHECK((st = tx_open(&again)) == 0, "the opener's transaction has lost its name: %08lx", st);
    if (again) CloseHandle(again);
    CloseHandle(gap_h);
    CHECK((st = tx_open(&again)) == ST(C0000034), "the name is still there: %08lx", st);
    CloseHandle(t);
}

/* ---- order: a thread that sees the result of a request, by its status or the bytes it wrote, and then looks into the port */
typedef struct { union { LONG st; void *p; }; ULONG_PTR n; } Io;
static HANDLE ord_port; static ULONG ord_missed; static volatile LONG ord_go, ord_done; static volatile LONG *volatile ord_word;
static DWORD WINAPI ord_look(void *a)
{
    LONG n = 0;
    (void)a;
    for (;;) {
        DWORD k, t = GetTickCount(); ULONG_PTR key; OVERLAPPED *ov = NULL;
        while (ord_go == n) if (GetTickCount() - t > 5000) return 1;
        if ((n = ord_go) < 0) return 0;
        while (*ord_word == 0x103) if (GetTickCount() - t > 5000) return 1;
        if (!GetQueuedCompletionStatus(ord_port, &k, &key, &ov, 0) && !ov) { ord_missed++; GetQueuedCompletionStatus(ord_port, &k, &key, &ov, 5000); }
        ord_done = n;
    }
}
static void ord_wait(LONG n) { for (DWORD t = GetTickCount(); ord_done != n && GetTickCount() - t < 5000;) YieldProcessor(); }
#define ROUNDS 400
static void order(void)
{
    static const char *const what[] = { "NtWriteFileGather", "NtReadFileScatter", "NtFsControlFile", "a resource manager's notification" };
    char path[MAX_PATH]; HANDLE f, t, tm = NULL, rm = NULL, tx, en; int i, k; LONG st = 0, n = 0; Io io; LARGE_INTEGER at = { 0 }; BYTE *page = VirtualAlloc(NULL, 0x2000, MEM_COMMIT, PAGE_READWRITE);
    union { void *p; ULONG64 q; } seg[2] = { { .q = 0 }, { .q = 0 } }; ULONG got[4]; Oa oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
    struct { void *key; ULONG kind; LARGE_INTEGER clock; ULONG len; } note; struct { HANDLE port; ULONG_PTR key; } to;
    seg[0].q = (ULONG_PTR)page;
    GetTempPathA(MAX_PATH, path); strcat(path, "nta_order");
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    ord_port = CreateIoCompletionPort(f, NULL, 5, 0);
    CHECK(f != INVALID_HANDLE_VALUE && ord_port, "%lu", GetLastError());
    CHECK(!(st = NT("NtCreateTransactionManager", HANDLE *, DWORD, Oa *, Str *, ULONG, ULONG)(&tm, 0x1F003F, &oa, NULL, 1 /* volatile */, 0)), "%08lx", st);
    CHECK(!(st = NT("NtCreateResourceManager", HANDLE *, DWORD, HANDLE, GUID *, Oa *, ULONG, Str *)(&rm, 0x1F007F, tm, NULL, NULL, 1 /* volatile */, NULL)), "%08lx", st);
    to.port = ord_port; to.key = 5;
    CHECK(!(st = NT("NtSetInformationResourceManager", HANDLE, int, void *, ULONG)(rm, 1, &to, sizeof to)), "%08lx", st);
    t = CreateThread(NULL, 0, ord_look, NULL, 0, NULL);
    for (k = 0; k < 4; k++) {
        ord_missed = 0;
        for (i = 0; i < ROUNDS; i++) {
            ULONG len = 0x103;
            io.p = NULL; io.st = 0x103; tx = en = NULL;
            if (k == 3) {
                st = NT("NtCreateTransaction", HANDLE *, DWORD, Oa *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, Str *)(&tx, 0x1F003F, NULL, NULL, tm, 0, 0, 0, NULL, NULL);
                if (!st) st = NT("NtCreateEnlistment", HANDLE *, DWORD, HANDLE, HANDLE, Oa *, ULONG, ULONG, void *)(&en, 0x1F001F, rm, tx, NULL, 0, 4 /* COMMIT */, (void *)0x10);
                if (!st) st = NT("NtGetNotificationResourceManager", HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR)(rm, &note, sizeof note, NULL, &len, 1, 0x7788);
                if (st != 0x103) break;
            }
            ord_word = k == 3 ? (volatile LONG *)&len : &io.st;
            ord_go = ++n;
            if (k < 2) st = NT(k ? "NtReadFileScatter" : "NtWriteFileGather", HANDLE, HANDLE, void *, void *, Io *, void *, ULONG, LARGE_INTEGER *, ULONG *)(f, NULL, NULL, &io, &io, seg, 0x1000, &at, NULL);
            else if (k == 2) st = NT("NtFsControlFile", HANDLE, HANDLE, void *, void *, Io *, ULONG, void *, ULONG, void *, ULONG)(f, NULL, NULL, &io, &io, 0x9003C /* FSCTL_GET_COMPRESSION */, NULL, 0, got, sizeof got);
            else st = NT("NtCommitTransaction", HANDLE, BOOLEAN)(tx, TRUE);
            if (st < 0) break;
            ord_wait(n);
            if (tx) { CloseHandle(en); CloseHandle(tx); }
        }
        CHECK(i == ROUNDS && ord_done == n, "%s, request %d: %08lx", what[k], i, st);
        CHECK(!ord_missed, "%s: %lu of %d times the result was there and no packet in the port", what[k], ord_missed, ROUNDS);
        if (ord_done != n) break;
    }
    ord_go = -1;
    CHECK(!WaitForSingleObject(t, 5000), "the watching thread hangs");
    CloseHandle(t); CloseHandle(rm); CloseHandle(tm); CloseHandle(f); CloseHandle(ord_port);
}

/* ---- steam */
static void steam(DWORD unix_pid)
{
    DWORD k; BYTE *b; ULONG n; qsi_t q = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    DWORD pid = windows_id(unix_pid), h = 0, listed = 0; LARGE_INTEGER a, z, fr; HANDLE p; BOOL ok; HKEY key;
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL) && !RegSetValueExA(key, "pid", 0, REG_DWORD, (BYTE *)&pid, sizeof pid), "ActiveProcess");
    RegCloseKey(key); pid = 0;
    q(5, NULL, 0, &n); n += 0x10000; b = calloc(1, n); CHECK(!q(5, b, n, &n), "class 5");
    for (BYTE *e = b;; e += *(ULONG *)e) {
        WCHAR *w = *(WCHAR **)(e + P_NAME);
        if (w && !_wcsicmp(w, L"steam.exe")) { pid = (DWORD)*(ULONG_PTR *)(e + P_ID); listed = *(ULONG *)(e + (X64 ? 0x60 : 0x4C)); }
        if (!*(ULONG *)e) break;
    }
    CHECK(pid, "steam.exe is not in the list");
    p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(p != NULL, "OpenProcess: %lu", GetLastError());
    QueryPerformanceFrequency(&fr); QueryPerformanceCounter(&a);
    ok = GetProcessHandleCount(p, &h); k = GetLastError();
    QueryPerformanceCounter(&z);
    CHECK(ok && h == listed && h, "GetProcessHandleCount: %d, error %lu, %lu handles, the list says %lu", ok, k, h, listed);
    CHECK((z.QuadPart - a.QuadPart) * 1000 / fr.QuadPart < 1000, "it took %lld ms", (z.QuadPart - a.QuadPart) * 1000 / fr.QuadPart);
}

/* ---- cost */
#define COUNTED(steps, call) do { int locked_; __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory"); call; __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(steps), "=d"(locked_) :: "memory"); (void)locked_; } while (0)
static void cost(void)
{
    qsi_t q = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation"); static BYTE b[400000]; ULONG n; int key = 0, iocp = 0, ev = 0, i; HANDLE h; LONG st = 0; OVERLAPPED *ov; ULONG_PTR k;
    Str s; Oa oa = { sizeof oa, NULL, &s, 0x40, NULL, NULL }; LONG (WINAPI *open)(HANDLE *, DWORD, Oa *) = (void *)GetProcAddress(nt, "NtOpenKey"), (WINAPI *open_ev)(HANDLE *, DWORD, Oa *) = (void *)GetProcAddress(nt, "NtOpenEvent"); HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    s.b = (WCHAR *)L"\\Registry\\Machine\\Software\\Microsoft"; s.n = s.m = (USHORT)(wcslen(s.b) * 2);
    LARGE_INTEGER t[4], fr; QueryPerformanceFrequency(&fr); const double ns = 1e9 / fr.QuadPart / 300;
    /* (this also makes ready what the first calls do once) */
    for (i = 0; i < 300; i++) { st = open(&h, KEY_READ, &oa); if (!st) CloseHandle(h); PostQueuedCompletionStatus(port, 1, 2, NULL); GetQueuedCompletionStatus(port, &n, &k, &ov, 0); q(5, b, sizeof b, &n); NT("NtQueryObject", HANDLE, int, void *, ULONG, ULONG *)(port, 2, b, sizeof b, &n); }
    QueryPerformanceCounter(&t[0]);
    for (i = 0; i < 300; i++) q(5, b, sizeof b, &n);
    QueryPerformanceCounter(&t[1]);
    for (i = 0; i < 300; i++) NT("NtQueryObject", HANDLE, int, void *, ULONG, ULONG *)(port, 2, b, sizeof b, &n);
    QueryPerformanceCounter(&t[2]);
    for (i = 0; i < 300; i++) NT("NtQueryObject", HANDLE, int, void *, ULONG, ULONG *)(port, 3, b, sizeof b, &n);
    QueryPerformanceCounter(&t[3]);
    COUNTED(key, st = open(&h, KEY_READ, &oa)); CHECK(!st, "%08lx", st); CloseHandle(h);
    COUNTED(iocp, PostQueuedCompletionStatus(port, 1, 2, NULL); GetQueuedCompletionStatus(port, &n, &k, &ov, 0));
    COUNTED(ev, st = open_ev(&h, EVENT_ALL_ACCESS, &oa)); CHECK(st == ST(C000003A), "%08lx", st);
    printf("NtOpenKey %d, post and get a packet %d, NtOpenEvent of no name %d instructions; class 5 %.0f, ObjectTypeInformation %.0f, ObjectTypesInformation %.0f ns\n", key, iocp, ev, (t[1].QuadPart - t[0].QuadPart) * ns, (t[2].QuadPart - t[1].QuadPart) * ns, (t[3].QuadPart - t[2].QuadPart) * ns);
    CHECK(key > 0 && iocp > 0 && ev > 0, "nothing was counted");
}

int main(int argc, char **argv)
{
    static const struct { const char *n; void (*f)(void); int by_name; } part[] = { { "instr", instr, 0 }, { "rtl", rtl, 0 }, { "procs", procs, 0 }, { "admin", admin, 0 }, { "policy", policy, 0 }, { "names", names, 0 }, { "gap", gap, 1 }, { "order", order, 0 }, { "msi", msi, 1 }, { "cost", cost, 1 } };
    setvbuf(stdout, NULL, _IONBF, 0);
    nt = GetModuleHandleA("ntdll"); GetModuleFileNameA(NULL, self, sizeof self);
    if (argc > 1 && !strcmp(argv[1], "nothing")) return 0;
    if (argc > 1 && !strcmp(argv[1], "state")) return admin_state();
    if (argc > 2 && !strcmp(argv[1], "lua")) return admin_child(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "audit")) return policy_audit();
#ifndef _WIN64
    if (argc > 1 && !strcmp(argv[1], "callback")) { void *in[3] = { (void *)1, 0, callback }; NT("NtSetInformationProcess", HANDLE, ULONG, void *, ULONG)(GetCurrentProcess(), 40, in, 12); return 1; }
#endif
    if (argc > 2 && !strcmp(argv[1], "value")) return policy_value(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "steam")) { steam(strtoul(argv[2], NULL, 10)); argc = 0; }
    for (int i = 0; argc && i < (int)(sizeof part / sizeof *part); i++) {
        int run = argc < 2 && !part[i].by_name;
        for (int k = 1; k < argc; k++) run |= !strcmp(argv[k], part[i].n);
        if (run) { DWORD t = GetTickCount(); part[i].f(); printf("%s: %lu ms, %d wrong so far\n", part[i].n, GetTickCount() - t, fails); }
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("NT ANSWERS OK\n");
    return 0;
}
