/* Wave 830 regression test (Wine kernel32/ntdll/advapi32 conformance burn-down): RtlNtStatusToDosError's full
 * table, RtlWow64GetThreadSelectorEntry's length and LDT selectors, NtSystemDebugControl without SeDebugPrivilege,
 * a queued user APC ending an alertable wait on a signaled object, EnterSynchronizationBarrier's flag check,
 * RtlExpandEnvironmentStrings(_U) on a short buffer, SEC_IMAGE section size and attributes, DuplicateHandle's
 * DUPLICATE_CLOSE_SOURCE value and DUPLICATE_SAME_ATTRIBUTES, and std handles inherited at the parent's values. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
/* 32 bits: NTSTATUS (signed) against status constants, handle values, DWORDs */
#define CHECKX(e, want) do { ULONG v_ = (ULONG)(ULONG_PTR)(e), w_ = (ULONG)(ULONG_PTR)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, v_, w_); fails++; } } while (0)

typedef LONG NTSTATUS_;
#ifndef DUPLICATE_SAME_ATTRIBUTES
#define DUPLICATE_SAME_ATTRIBUTES 4
#endif
static HMODULE nt;
#define NTFN(name, type) __typeof__(type) name = (__typeof__(type))(void *)GetProcAddress(nt, #name)

static void test_status_map(void)
{
    NTFN(RtlNtStatusToDosError, ULONG (WINAPI *)(NTSTATUS_));
    CHECK(RtlNtStatusToDosError != NULL);
    if (!RtlNtStatusToDosError) return;
    static const struct { DWORD st, err; } t[] = {
        { 0, 0 }, { 0x103, 997 }, { 0x105, 234 }, { 0xC0000034, 2 }, { 0xC0000016, 234 }, { 0xC0000141, 59 },
        { 0xC00001AC, 1656 }, { 0xC0000184, 22 }, { 0xC000000E, 433 }, { 0xC0000142, 1114 }, { 0x40000002, 87 },
        { 0x8000000B, 1391 }, { 0xC000017C, 1018 },
        { 0xE0000001, 0xE0000001 },      /* customer codes pass through */
        { 0xD0000034, 2 },               /* 0xD... is 0xC... */
        { 0xC0010005, 5 }, { 0x80070005, 5 }, { 0xC0070057, 0x57 },
        { 0xC0FFFFFF, 317 },             /* unmapped: ERROR_MR_MID_NOT_FOUND */
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) CHECKX(RtlNtStatusToDosError((NTSTATUS_)t[i].st), t[i].err);
}

static void test_selector_and_debug_control(void)
{
#ifdef _WIN64
    typedef struct { DWORD Selector; BYTE Entry[8]; } TDI;
    NTFN(RtlWow64GetThreadSelectorEntry, NTSTATUS_ (WINAPI *)(HANDLE, TDI *, ULONG, ULONG *));
    CHECK(RtlWow64GetThreadSelectorEntry != NULL);
    if (RtlWow64GetThreadSelectorEntry) {
        TDI info = { 0x2b };
        ULONG len = 0xdeadbeef;
        CHECKX(RtlWow64GetThreadSelectorEntry(GetCurrentThread(), &info, sizeof info, &len), 0);
        CHECKX(len, 8);                                  /* the descriptor, not the whole structure */
        CHECKX(info.Entry[5], 0xF3);                     /* present, DPL 3, data read/write */
        info.Selector = 0;
        len = 0xdeadbeef;
        CHECKX(RtlWow64GetThreadSelectorEntry(GetCurrentThread(), &info, sizeof info, &len), 0);   /* null selector */
        CHECKX(len, 8);
        info.Selector = 0x0f;                            /* an LDT selector: none in this process */
        len = 0xdeadbeef;
        CHECKX(RtlWow64GetThreadSelectorEntry(GetCurrentThread(), &info, sizeof info, &len), 0xC0000001);
        CHECKX(len, 0xdeadbeef);
        CHECKX(RtlWow64GetThreadSelectorEntry(GetCurrentThread(), &info, sizeof info - 1, &len), 0xC0000004);
    }
#endif
    NTFN(NtSystemDebugControl, NTSTATUS_ (WINAPI *)(ULONG, void *, ULONG, void *, ULONG, ULONG *));
    NTFN(RtlAdjustPrivilege, NTSTATUS_ (WINAPI *)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *));
    CHECK(NtSystemDebugControl && RtlAdjustPrivilege);
    if (NtSystemDebugControl && RtlAdjustPrivilege) {
        BOOLEAN was = FALSE;
        RtlAdjustPrivilege(20 /* SeDebugPrivilege */, FALSE, FALSE, &was);   /* (not held at all: fails, also fine) */
        for (ULONG cls = 0; cls < 40; cls++) {
            NTSTATUS_ st = NtSystemDebugControl(cls, NULL, 0, NULL, 0, NULL);
#ifdef _WIN64
            CHECK(st == (NTSTATUS_)0xC0000022 || st == (NTSTATUS_)0xC0000354 || st == (NTSTATUS_)0xC0000004);
#else
            CHECK(st == (NTSTATUS_)0xC0000002 || st == (NTSTATUS_)0xC0000004 || st == (NTSTATUS_)0xC0000354);
#endif
        }
    }
}

static LONG apc_runs;
static void CALLBACK apc(ULONG_PTR arg) { (void)arg; InterlockedIncrement(&apc_runs); }

static void test_alertable_waits(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev && ev2);
    DWORD timeouts[] = { 0, 2, INFINITE };
    for (int i = 0; i < 3; i++) {
        apc_runs = 0;
        SetEvent(ev);
        CHECK(QueueUserAPC(apc, GetCurrentThread(), 0));
        CHECKX(WaitForSingleObjectEx(ev, timeouts[i], TRUE), WAIT_IO_COMPLETION);   /* the APC wins */
        CHECKX(apc_runs, 1);
        CHECKX(WaitForSingleObject(ev, 0), WAIT_OBJECT_0);   /* not taken by the alerted wait */
    }
    /* several objects, one signaled */
    apc_runs = 0;
    SetEvent(ev2);
    CHECK(QueueUserAPC(apc, GetCurrentThread(), 0));
    HANDLE hs[2] = { ev, ev2 };
    CHECKX(WaitForMultipleObjectsEx(2, hs, FALSE, 0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(apc_runs, 1);
    CHECKX(WaitForSingleObject(ev2, 0), WAIT_OBJECT_0);
    /* NtWaitForSingleObject: STATUS_USER_APC */
    NTFN(NtWaitForSingleObject, NTSTATUS_ (WINAPI *)(HANDLE, BOOLEAN, const LARGE_INTEGER *));
    CHECK(NtWaitForSingleObject != NULL);
    if (NtWaitForSingleObject) {
        LARGE_INTEGER zero = { .QuadPart = 0 };
        apc_runs = 0;
        SetEvent(ev);
        CHECK(QueueUserAPC(apc, GetCurrentThread(), 0));
        CHECKX(NtWaitForSingleObject(ev, TRUE, &zero), 0xC0);
        CHECKX(apc_runs, 1);
        CHECKX(NtWaitForSingleObject(ev, FALSE, &zero), 0);
    }
    /* not alertable: the object, the APC stays queued */
    apc_runs = 0;
    SetEvent(ev);
    CHECK(QueueUserAPC(apc, GetCurrentThread(), 0));
    CHECKX(WaitForSingleObjectEx(ev, 0, FALSE), WAIT_OBJECT_0);
    CHECKX(apc_runs, 0);
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(apc_runs, 1);
    /* misuse: a bad handle still fails first */
    CHECKX(WaitForSingleObjectEx((HANDLE)(ULONG_PTR)0xBAD0, 0, TRUE), WAIT_FAILED);
    CHECKX(GetLastError(), ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    CloseHandle(ev2);
}

static jmp_buf barrier_jmp;
static volatile DWORD barrier_code;
static LONG CALLBACK barrier_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xC000000D) return EXCEPTION_CONTINUE_SEARCH;
    barrier_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(barrier_jmp, 1);
}

static void test_barrier(void)
{
    SYNCHRONIZATION_BARRIER b;
    CHECK(InitializeSynchronizationBarrier(&b, 1, 0));
    void *veh = AddVectoredExceptionHandler(1, barrier_veh);
    CHECK(veh != NULL);
    for (int i = 3; i < 32; i++) {
        barrier_code = 0;
        if (!setjmp(barrier_jmp)) {
            EnterSynchronizationBarrier(&b, 1u << i);
            fprintf(stderr, "FAIL: EnterSynchronizationBarrier flag %#x did not raise\n", 1u << i);
            fails++;
        }
        CHECKX(barrier_code, 0xC000000D);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(EnterSynchronizationBarrier(&b, SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY | SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY |
                                          SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE));
    CHECK(DeleteSynchronizationBarrier(&b));
}

static void test_expand(void)
{
    NTFN(RtlExpandEnvironmentStrings, NTSTATUS_ (WINAPI *)(const WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *));
    NTFN(RtlExpandEnvironmentStrings_U, NTSTATUS_ (WINAPI *)(const WCHAR *, const UNICODE_STRING *, UNICODE_STRING *, ULONG *));
    CHECK(RtlExpandEnvironmentStrings && RtlExpandEnvironmentStrings_U);
    if (!RtlExpandEnvironmentStrings || !RtlExpandEnvironmentStrings_U) return;
    CHECK(SetEnvironmentVariableW(L"W830VAR", L"WINE"));
    static const struct { const WCHAR *in, *out; SIZE_T count, need; } t[] = {
        { L"Long long value", L"abcdefghijklmnopqrstuv", 1, 16 },   /* text: one short, no NUL */
        { L"Long long value", L"Locdefghijklmnopqrstuv", 3, 16 },
        { L"Long long value", L"Long long value", 16, 16 },
        { L"%W830VAR% long long", L"", 1, 15 },                    /* a value: whole or not, NUL where it would start */
        { L"%W830VAR% long long", L"WINE", 5, 15 },
        { L"%W830VAR% long long", L"WINE fghijklmnopqrstuv", 6, 15 },
        { L"%W830VAR%%W830VAR% long", L"WINE", 8, 14 },
        { L"%W830VAR% long long", L"WINE long long", 15, 15 },
        { L"%W830NOPE% x", L"%W830NOPE% x", 13, 13 },             /* unknown names stay */
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        WCHAR buf[64];
        wcscpy(buf, L"abcdefghijklmnopqrstuv");
        SIZE_T len = 0;
        NTSTATUS_ st = RtlExpandEnvironmentStrings(NULL, t[i].in, wcslen(t[i].in), buf, t[i].count, &len);
        CHECKX(st, t[i].count >= t[i].need ? 0 : 0xC0000023);
        CHECKX(len, t[i].need);
        if (wcscmp(buf, t[i].out)) { fprintf(stderr, "FAIL expand %zu: got %ls\n", i, buf); fails++; }
        /* the UNICODE_STRING form: the same buffer rules, Length on success only */
        wcscpy(buf, L"abcdefghijklmnopqrstuv");
        UNICODE_STRING src = { (USHORT)(wcslen(t[i].in) * 2), (USHORT)(wcslen(t[i].in) * 2), (WCHAR *)t[i].in };
        UNICODE_STRING dst = { 0x7777, (USHORT)(t[i].count * 2), buf };
        ULONG blen = 0;
        st = RtlExpandEnvironmentStrings_U(NULL, &src, &dst, &blen);
        CHECKX(st, t[i].count >= t[i].need ? 0 : 0xC0000023);
        CHECKX(blen, t[i].need * 2);
        CHECKX(dst.Length, st ? 0x7777 : (t[i].need - 1) * 2);
        if (wcscmp(buf, t[i].out)) { fprintf(stderr, "FAIL expand_U %zu: got %ls\n", i, buf); fails++; }
    }
    /* no buffer: only the size */
    SIZE_T len = 0;
    CHECKX(RtlExpandEnvironmentStrings(NULL, L"%W830VAR%", 9, NULL, 0, &len), 0xC0000023);
    CHECKX(len, 5);
    SetEnvironmentVariableW(L"W830VAR", NULL);
}

static void test_image_section(void)
{
    NTFN(NtCreateSection, NTSTATUS_ (WINAPI *)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE));
    NTFN(NtQuerySection, NTSTATUS_ (WINAPI *)(HANDLE, int, void *, SIZE_T, SIZE_T *));
    CHECK(NtCreateSection && NtQuerySection);
    if (!NtCreateSection || !NtQuerySection) return;
    WCHAR path[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, path, MAX_PATH));
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    const BYTE *base = (const BYTE *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nh = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    LONGLONG pages = (nh->OptionalHeader.SizeOfImage + 0xFFF) & ~0xFFFLL;
    struct { void *BaseAddress; ULONG Attributes; LARGE_INTEGER Size; } sbi;
    HANDLE s = NULL;
    CHECKX(NtCreateSection(&s, SECTION_QUERY | SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f), 0);
    if (s) {
        SIZE_T ret = 0;
        CHECKX(NtQuerySection(s, 0, &sbi, sizeof sbi, &ret), 0);
        CHECKX(ret, sizeof sbi);
        CHECKX(sbi.Attributes, SEC_IMAGE | 0x800000 /* SEC_FILE */);
        CHECKX(sbi.Size.QuadPart, pages);   /* SizeOfImage in whole pages */
        void *view = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
        CHECK(view != NULL);   /* still maps */
        if (view) UnmapViewOfFile(view);
        CloseHandle(s);
    }
    LARGE_INTEGER max = { .QuadPart = pages };
    s = NULL;
    CHECKX(NtCreateSection(&s, SECTION_QUERY, NULL, &max, PAGE_READONLY, SEC_IMAGE, f), 0);
    if (s) CloseHandle(s);
    max.QuadPart = pages + 1;   /* past the image's pages */
    s = (HANDLE)(ULONG_PTR)0xdead;
    CHECKX(NtCreateSection(&s, SECTION_QUERY, NULL, &max, PAGE_READONLY, SEC_IMAGE, f), 0xC0000040);
    CHECKX(s, sizeof(void *) == 8 ? 0xdead : 0);   /* untouched; WoW64 writes a zero (Win11 26100) */
    /* a data section of the same file is SEC_FILE, its size the file's */
    s = NULL;
    CHECKX(NtCreateSection(&s, SECTION_QUERY, NULL, NULL, PAGE_READONLY, SEC_COMMIT, f), 0);
    if (s) {
        CHECKX(NtQuerySection(s, 0, &sbi, sizeof sbi, NULL), 0);
        CHECKX(sbi.Attributes, 0x800000 /* SEC_FILE */);
        CHECKX(sbi.Size.QuadPart, GetFileSize(f, NULL));
        CloseHandle(s);
    }
    CloseHandle(f);
}

static void test_duplicate(void)
{
    HANDLE me = GetCurrentProcess();
    HANDLE a = CreateEventW(NULL, FALSE, FALSE, NULL), b = CreateEventW(NULL, FALSE, FALSE, NULL), out = NULL;
    CHECK(a && b);
    HANDLE low = a < b ? a : b, high = a < b ? b : a;
    CloseHandle(low);   /* a free value below the source */
    CHECK(DuplicateHandle(me, high, me, &out, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECKX(out, high);   /* the copy keeps the source's value */
    DWORD info = 0xdead;
    CHECK(GetHandleInformation(out, &info));
    CHECKX(info, 0);
    CHECK(DuplicateHandle(me, out, me, &out, 0, TRUE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECKX(out, high);
    CHECK(GetHandleInformation(out, &info));
    CHECKX(info, HANDLE_FLAG_INHERIT);   /* bInheritHandle applies without DUPLICATE_SAME_ATTRIBUTES */
    /* DUPLICATE_SAME_ATTRIBUTES: the source's flags, whatever bInheritHandle says */
    CHECK(SetHandleInformation(out, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE));
    HANDLE c = NULL;
    CHECK(DuplicateHandle(me, out, me, &c, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES));
    CHECK(GetHandleInformation(c, &info));
    CHECKX(info, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
    CHECK(SetHandleInformation(c, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    CHECK(CloseHandle(c));
    CHECK(SetHandleInformation(out, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    CHECK(DuplicateHandle(me, out, me, &c, 0, TRUE, DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES));
    CHECK(GetHandleInformation(c, &info));
    CHECKX(info, 0);
    CloseHandle(c);
    CloseHandle(out);
    /* the only handle of a named object: the object (its name, its state) lives on in the copy */
    HANDLE named = CreateEventW(NULL, TRUE, TRUE, L"w830-dup-last"), moved = NULL;
    CHECK(named != NULL);
    CHECK(DuplicateHandle(me, named, me, &moved, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECKX(moved, named);
    HANDLE again = OpenEventW(SYNCHRONIZE, FALSE, L"w830-dup-last");
    CHECK(again != NULL);
    CHECKX(WaitForSingleObject(again, 0), WAIT_OBJECT_0);
    CloseHandle(again);
    CloseHandle(moved);
    /* misuse: a closed source */
    SetLastError(0xdeadbeef);
    CHECK(!DuplicateHandle(me, high, me, &out, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECKX(GetLastError(), ERROR_INVALID_HANDLE);
}

/* the child: its std output is the inherited handle at the value the parent passed (argv[2]) */
static int child_std(const char *val)
{
    HANDLE want = (HANDLE)(ULONG_PTR)strtoull(val, NULL, 16);
    int bad = 0;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h != want) bad |= 1;
    DWORD info = 0;
    if (!GetHandleInformation(h, &info) || !(info & HANDLE_FLAG_INHERIT)) bad |= 2;
    if (GetFileType(h) != FILE_TYPE_DISK) bad |= 4;
    STARTUPINFOW si = { sizeof si };
    GetStartupInfoW(&si);
    if (si.hStdOutput != want) bad |= 8;
    DWORD n = 0;
    if (!WriteFile(h, "child", 5, &n, NULL) || n != 5) bad |= 16;
    return bad;
}

static void test_std_inherit(void)
{
    WCHAR exe[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH], cmd[MAX_PATH * 2];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH));
    CHECK(GetTempPathW(MAX_PATH, tmp));
    CHECK(GetTempFileNameW(tmp, L"w830", 0, file));
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    swprintf(cmd, MAX_PATH * 2, L"\"%ls\" wave830-std %llx", exe, (unsigned long long)(ULONG_PTR)f);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = f;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        CHECKX(WaitForSingleObject(pi.hProcess, 30000), WAIT_OBJECT_0);
        DWORD code = 0xdead;
        CHECK(GetExitCodeProcess(pi.hProcess, &code));
        CHECKX(code, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        char buf[16] = { 0 };
        DWORD n = 0;
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        CHECK(ReadFile(f, buf, sizeof buf - 1, &n, NULL) && n == 5 && !memcmp(buf, "child", 5));
    }
    CloseHandle(f);
    DeleteFileW(file);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "wave830-std")) return child_std(argv[2]);
    nt = GetModuleHandleA("ntdll.dll");
    test_status_map();
    test_selector_and_debug_control();
    test_alertable_waits();
    test_barrier();
    test_expand();
    test_image_section();
    test_duplicate();
    test_std_inherit();
    if (fails) { printf("wave_830: %d failure(s)\n", fails); return 1; }
    printf("WAVE_830 OK\n");
    return 0;
}
