/*
 * What a program finds in ntdll, on its stacks and through native file names. One part per run; what Windows 11 26100 answers is
 * recorded in RUN21-ANSWERS.md and in the conformance units named here.
 *   stub     the first bytes of the system call functions (q1440.stub.*), in memory and in the file; a copy of
 *            NtQueryInformationProcess out of the file works (ntdll:virtual; bug: the 32-bit one jumped to an address of the file)
 *   stack    a stack with one page left below its committed part has a guard page there (ntdll:virtual test_RtlCreateUserStack)
 *   names    native names of System32 in a 32-bit program (ntdll:directory test_redirection)
 *   handles  GetHandleInformation of the pseudo handles (q1440.close.plain.*), a folder's classes on a file (q1440.dir.a_file.*)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define IS(got, want) do { long g_ = (long)(got); if (g_ != (long)(want)) { printf("FAIL line %d: %s = %lx, want %lx\n", __LINE__, #got, g_, (long)(want)); fails++; } } while (0)
#define OK(c) do { if (!(c)) { printf("FAIL line %d: %s (%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define NOT_FOUND ((LONG)0xC0000034)
#define NO_PATH ((LONG)0xC000003A)
static HMODULE nt;
#define NT(name) ((void *)GetProcAddress(nt, name))

typedef LONG (WINAPI *qip_t)(HANDLE, int, void *, ULONG, ULONG *);
/* ntdll's file as it is on the disk; at: where the function's bytes are in it */
static BYTE *file; static DWORD file_size;
static BYTE *at(const void *fn)
{
    DWORD rva = (DWORD)((BYTE *)fn - (BYTE *)nt);
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(file + ((IMAGE_DOS_HEADER *)file)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(h);
    for (int i = 0; i < h->FileHeader.NumberOfSections; i++)
        if (rva >= s[i].VirtualAddress && rva - s[i].VirtualAddress < s[i].SizeOfRawData && s[i].PointerToRawData + (rva - s[i].VirtualAddress) + 32 <= file_size)
            return file + s[i].PointerToRawData + (rva - s[i].VirtualAddress);
    return NULL;
}
static void copy_works(const BYTE *from)
{
    ULONG_PTR pbi[6] = { 0 }; ULONG len = 0;
    BYTE *x = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memset(x, 0xCC, 4096); memcpy(x + 100, from, 32); FlushInstructionCache(GetCurrentProcess(), x, 4096);
    IS(((qip_t)(x + 100))(GetCurrentProcess(), 0 /* ProcessBasicInformation */, pbi, sizeof pbi, &len), 0);
    IS(len, sizeof pbi); IS(pbi[4], GetCurrentProcessId());
    IS(((qip_t)(x + 100))((HANDLE)(ULONG_PTR)0x7FFFFFF0, 0, pbi, sizeof pbi, &len), 0xC0000008);
    VirtualFree(x, 0, MEM_RELEASE);
}
static void stub(void)
{
    static const struct { const char *name; DWORD eax; int args; } fn[] = {
        { "NtClose", 0x0003000F, 1 }, { "NtCreateFile", 0x55, 11 }, { "NtReadFile", 0x001A0006, 9 }, { "NtDelayExecution", 0x00060034, 2 },
        { "NtTerminateProcess", 0x0007002C, 2 }, { "NtTestAlert", 0x000201D3, 0 }, { "NtContinue", 0x43, 2 }, { "NtSetContextThread", 0x19A, 2 },
        { "NtAllocateVirtualMemory", 0x18, 6 }, { "NtProtectVirtualMemory", 0x50, 5 }, { "NtCreateThreadEx", 0xC9, 11 },
        { "NtWaitForSingleObject", 0x000D0004, 3 }, { "NtQueryPerformanceCounter", 0x00050031, 2 }, { "NtQueryInformationThread", 0x25, 5 },
        { "NtSetInformationProcess", 0x1C, 4 }, { "NtQuerySystemInformation", 0x36, 4 }, { "NtRaiseException", 0x174, 3 },
        { "NtCallbackReturn", 5, 3 }, { "NtMapViewOfSection", 0x28, 10 }, { "NtDeviceIoControlFile", 0x001B0007, 10 }, { "NtQueryInformationProcess", 0x19, 5 },
    };
    WCHAR path[MAX_PATH]; HANDLE h;
    GetSystemDirectoryW(path, 200); wcscat(path, L"\\ntdll.dll");
    h = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); OK(h != INVALID_HANDLE_VALUE);
    file_size = GetFileSize(h, NULL); file = malloc(file_size);
    OK(ReadFile(h, file, file_size, &file_size, NULL)); CloseHandle(h);
    for (size_t i = 0; i < sizeof fn / sizeof *fn; i++) {
        const BYTE *p = NT(fn[i].name), *f = at(p); BYTE want[32]; int n, addr = 0;
        const int qip = !strcmp(fn[i].name, "NtQueryInformationProcess");
        if (!f) { printf("FAIL: %s is not in the file\n", fn[i].name); fails++; continue; }
#ifdef _WIN64
        static const BYTE head[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3 };
        const DWORD num = fn[i].eax & 0xFFFF;
        memcpy(want, head, n = sizeof head); memcpy(want + 4, &num, 4);
        (void)qip;
#else
        static const BYTE self[] = { 0xE8, 0, 0, 0, 0, 0x5A, 0x80, 0x7A, 0x14, 0x4B, 0x75, 0x0E, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0x14, 0, 0, 0 };
        static const BYTE edx[] = { 0xBA, 0, 0, 0, 0, 0xFF, 0xD2, 0xC2, 0, 0, 0x90 }, ret[] = { 0xC3, 0x8D, 0x49, 0 };
        want[0] = 0xB8; memcpy(want + 1, &fn[i].eax, 4);
        if (qip) memcpy(want + 5, self, n = sizeof self), n = 27;   /* (the image base follows) */
        else {
            memcpy(want + 5, edx, sizeof edx); want[13] = (BYTE)(fn[i].args * 4); n = 16; addr = 6;
            if (!fn[i].args) memcpy(want + 12, ret, 4);
            memcpy(want + addr, p + addr, 4);
        }
#endif
        if (memcmp(p, want, n)) { printf("FAIL: %s:", fn[i].name); for (int k = 0; k < 32; k++) printf(" %02X", p[k]); printf("\n"); fails++; }
        if (addr) memcpy(want + addr, f + addr, 4);
        if (memcmp(f, want, n)) { printf("FAIL: %s in the file:", fn[i].name); for (int k = 0; k < 32; k++) printf(" %02X", f[k]); printf("\n"); fails++; }
    }
    copy_works(NT("NtQueryInformationProcess"));
    copy_works(at(NT("NtQueryInformationProcess")));
    free(file);
}

typedef struct { void *OldBase, *OldLimit, *Base, *Limit, *Dealloc; } ITEB;
static volatile DWORD seen, times;
/* the page is a part of the stack then: the write goes through (a second exception would come for ever) */
static LONG CALLBACK overflow(EXCEPTION_POINTERS *e) { seen = e->ExceptionRecord->ExceptionCode; if (times++) ExitThread(2); return EXCEPTION_CONTINUE_EXECUTION; }
static DWORD WINAPI to_the_end(void *limit) { *(BYTE **)limit = *(BYTE **)((BYTE *)NtCurrentTeb() + 2 * sizeof(void *)); (*(volatile BYTE **)limit)[-1] = 1; return 1; }
static void stack(void)
{
    LONG (WINAPI *create)(SIZE_T, SIZE_T, ULONG, SIZE_T, SIZE_T, ITEB *) = NT("RtlCreateUserStack");
    void (WINAPI *gone)(void *) = NT("RtlFreeUserStack");
    static const struct { SIZE_T commit; DWORD state, protect; SIZE_T size; } c[] = {
        { 0x100000, MEM_COMMIT, PAGE_READWRITE, 0x100000 }, { 0xFF000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD, 0x1000 }, { 0xFE000, MEM_RESERVE, 0, 0x1000 },
    };
    for (int i = 0; i < 3; i++) {
        ITEB s; MEMORY_BASIC_INFORMATION m;
        IS(create(c[i].commit, 0x100000, 0, 1, 1, &s), 0); IS((BYTE *)s.Base - (BYTE *)s.Limit, c[i].commit);
        OK(VirtualQuery(s.Dealloc, &m, sizeof m)); IS(m.State, c[i].state); IS(m.Protect, c[i].protect); IS(m.RegionSize, c[i].size);
        gone(s.Dealloc);
    }
    /* such a thread that reaches its last page: the overflow, not an access violation */
    BYTE *limit = NULL; DWORD code = 0; void *v = AddVectoredExceptionHandler(1, overflow);
    LONG (WINAPI *start)(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *) = NT("RtlCreateUserThread");
    HANDLE t = NULL; IS(start(GetCurrentProcess(), NULL, FALSE, 0, 0x100000, 0xFF000, to_the_end, &limit, &t, NULL), 0);
    WaitForSingleObject(t, INFINITE); OK(GetExitCodeThread(t, &code)); CloseHandle(t);
    RemoveVectoredExceptionHandler(v);
    IS(code, 1); IS(seen, EXCEPTION_STACK_OVERFLOW); IS(times, 1); IS((ULONG_PTR)limit & 0xFFFF, 0x1000);
}

typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attributes; void *Sd, *Qos; } OA;
typedef struct { union { LONG Status; void *P; } u; ULONG_PTR Information; } IOSB;
static LONG nt_open(HANDLE *h, HANDLE root, const WCHAR *name, int folder)
{
    LONG (WINAPI *create)(HANDLE *, DWORD, OA *, IOSB *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = NT("NtCreateFile");
    US n = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2), name }; OA oa = { sizeof oa, root, &n, 0x40, NULL, NULL }; IOSB io;
    *h = NULL;
    return create(h, (folder ? FILE_LIST_DIRECTORY : FILE_READ_DATA) | SYNCHRONIZE, &oa, &io, NULL, 0, 7, 1 /* FILE_OPEN */, 0x20 | (folder ? 0x4001 : 0x40), NULL, 0);
}
static DWORD index_of(HANDLE h) { BY_HANDLE_FILE_INFORMATION i = { 0 }; GetFileInformationByHandle(h, &i); return i.nFileIndexLow; }
static void put(const WCHAR *p) { HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); OK(h != INVALID_HANDLE_VALUE); CloseHandle(h); }
static void names(void)
{
    enum { NATIVE = 1, WOW = 2 };   /* or a status */
    static const struct { const WCHAR *root, *name; LONG want; } t[] = {
        { NULL, L"\\??\\C:\\windows\\system32\\tcb1440.txt", WOW },
        { L"\\??\\C:\\", L"windows\\system32\\tcb1440.txt", NATIVE },
        { L"\\??\\C:\\windows", L"system32\\tcb1440.txt", WOW },
        { L"\\??\\C:\\windows\\system32", L"tcb1440.txt", WOW },
        { L"\\??\\C:\\windows\\system32", L"", WOW },
        { L"\\??\\C:\\windows\\system32", L"tcb1440n.txt", NOT_FOUND },          /* is only in the native one */
        { L"\\??\\C:\\windows\\system32", L"drivers\\etc\\hosts", NO_PATH },
        { L"\\??\\C:\\windows\\system32\\drivers\\etc", L"hosts", 0 },
        { NULL, L"\\DosDevices\\C:\\windows\\system32\\tcb1440.txt", NATIVE },
        { L"\\DosDevices\\C:\\", L"windows\\system32\\tcb1440.txt", NATIVE },
        { L"\\DosDevices\\C:\\windows", L"system32\\tcb1440.txt", WOW },
        { L"\\DosDevices\\C:\\windows\\system32", L"tcb1440.txt", WOW },
        { L"\\DosDevices\\C:\\windows\\system32", L"", NATIVE },
        { L"\\DosDevices\\C:\\windows\\system32", L"tcb1440n.txt", NOT_FOUND },
        { L"\\DosDevices\\C:\\windows\\system32", L"drivers\\etc\\hosts", 0 },
        { L"\\DosDevices\\C:\\windows\\system32\\drivers\\etc", L"", 0 },
        { NULL, L"\\??\\C:\\windows\\sysnative\\tcb1440.txt", NATIVE },
        { L"\\??\\C:\\", L"windows\\sysnative\\tcb1440.txt", NO_PATH },
        { L"\\??\\C:\\windows", L"sysnative\\tcb1440.txt", NATIVE },
        { L"\\??\\C:\\windows\\sysnative", L"tcb1440.txt", WOW },
        { L"\\??\\C:\\windows\\sysnative", L"", NATIVE },
        { NULL, L"\\DosDevices\\C:\\windows\\sysnative\\tcb1440.txt", NO_PATH },
        { L"\\DosDevices\\C:\\", L"windows\\sysnative\\tcb1440.txt", NO_PATH },
        { L"\\DosDevices\\C:\\windows", L"sysnative\\tcb1440.txt", NATIVE },
        { L"\\DosDevices\\C:\\windows\\sysnative", L"", NOT_FOUND },
    };
    const int wow = sizeof(void *) == 4;
    const WCHAR *nat = wow ? L"C:\\windows\\sysnative" : L"C:\\windows\\system32", *w32 = L"C:\\windows\\syswow64";
    WCHAR p[4][MAX_PATH]; DWORD id[2][2];
    _snwprintf(p[0], MAX_PATH, L"%ls\\tcb1440.txt", nat); _snwprintf(p[1], MAX_PATH, L"%ls\\tcb1440.txt", w32); _snwprintf(p[2], MAX_PATH, L"%ls\\tcb1440n.txt", nat);
    for (int i = 0; i < 3; i++) put(p[i]);
    for (int i = 0; i < 2; i++) for (int folder = 0; folder < 2; folder++) {
        HANDLE h = CreateFileW(folder ? i ? w32 : nat : p[i], FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        OK(h != INVALID_HANDLE_VALUE); id[i][folder] = index_of(h); CloseHandle(h);
    }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        HANDLE root = NULL, h = NULL; LONG st = 0, want = t[i].want; const int folder = !*t[i].name; DWORD f;
        if (!wow && (wcsstr(t[i].name, L"sysnative") || (t[i].root && wcsstr(t[i].root, L"sysnative")) || want == NO_PATH)) continue;
        if (!wow) want = want == NOT_FOUND ? 0 : want == WOW ? NATIVE : want;   /* a 64-bit program is not redirected */
        if (t[i].root) st = nt_open(&root, NULL, t[i].root, 1);
        if (!st && folder) h = root;
        else if (!st) st = nt_open(&h, root, t[i].name, 0);
        f = st ? 0 : index_of(h);
        if (want < 0 ? st != want : st || (want && f != id[want - 1][folder])) {
            printf("FAIL: \"%ls\" + \"%ls\": %lx, %s\n", t[i].root ? t[i].root : L"", t[i].name, st, st ? "" : f == id[0][folder] ? "native" : f == id[1][folder] ? "SysWOW64" : "?");
            fails++;
        }
        if (h) CloseHandle(h);
        if (root && root != h) CloseHandle(root);
    }
    for (int i = 0; i < 3; i++) DeleteFileW(p[i]);
}

static void handles(void)
{
    static const struct { int h; BOOL ok; } c[] = { { -1, 1 }, { -2, 1 }, { -3, 0 }, { -4, 0 }, { -5, 0 }, { -6, 0 }, { -7, 0 }, { 0, 0 } };
    static const struct { DWORD access, err; } f[] = { { GENERIC_READ, 87 }, { FILE_READ_ATTRIBUTES, 5 } };
    static const int classes[] = { 10, 11, 14, 15 };   /* FileIdBothDirectory(Restart)Info, FileFullDirectory(Restart)Info */
    static char buf[4096]; WCHAR path[MAX_PATH];
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
        DWORD fl = 0; SetLastError(0);
        BOOL r = GetHandleInformation((HANDLE)(LONG_PTR)c[i].h, &fl);
        if (r != c[i].ok || GetLastError() != (r ? 0 : 6)) { printf("FAIL: GetHandleInformation(%d): %d/%lu\n", c[i].h, r, GetLastError()); fails++; }
    }
    GetModuleFileNameW(NULL, path, MAX_PATH);
    for (int i = 0; i < 2; i++) {
        HANDLE h = CreateFileW(path, f[i].access, 7, NULL, OPEN_EXISTING, 0, NULL); OK(h != INVALID_HANDLE_VALUE);
        for (int k = 0; k < 4; k++) { SetLastError(0); IS(GetFileInformationByHandleEx(h, classes[k], buf, sizeof buf), 0); IS(GetLastError(), f[i].err); }
        CloseHandle(h);
    }
    GetSystemDirectoryW(path, MAX_PATH);
    for (int i = 0; i < 2; i++) {   /* a folder answers, or 5 */
        HANDLE h = CreateFileW(path, i ? FILE_READ_ATTRIBUTES : FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); OK(h != INVALID_HANDLE_VALUE);
        SetLastError(0); IS(GetFileInformationByHandleEx(h, 10, buf, sizeof buf), !i); IS(GetLastError(), i ? 5 : 0);
        CloseHandle(h);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = { { "stub", stub }, { "stack", stack }, { "names", names }, { "handles", handles } };
    nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t i = 0; argc > 1 && i < sizeof parts / sizeof *parts; i++) if (!strcmp(argv[1], parts[i].name)) {
        parts[i].fn();
        if (!fails) printf("CONF B 1440 OK\n");
        return fails != 0;
    }
    return 2;
}
