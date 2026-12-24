/* Denuvo preloader-style in-image ntdll hooks (ARC Raiders): VirtualProtect RWX + 5-byte JMP detours on NtCreateFile,
 * NtReadFile, NtWriteFile, NtQueryInformationFile, NtSetInformationFile, NtFlushBuffersFile and NtClose that chain to
 * trampolines, XOR-decrypt/encrypt one file's data and report a virtual file size. The Win32 file APIs must go through
 * them (Windows: kernelbase calls the ntdll exports), and stop doing so once the original bytes are restored. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE Root; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;

enum { XOR_KEY = 0x5A };
static const LONGLONG VIRT_SIZE = 0x123456;
static HANDLE g_vfs;   /* the handle the NtCreateFile hook tagged */
static int n_create, n_read, n_write, n_qif, n_sif, n_flush, n_close;
static BYTE g_ren[1200];   /* the last FILE_RENAME_INFORMATION */

typedef NTSTATUS (WINAPI *create_t)(HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *rw_t)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *info_t)(HANDLE, IOSB *, void *, ULONG, int);
typedef NTSTATUS (WINAPI *flush_t)(HANDLE, IOSB *);
typedef NTSTATUS (WINAPI *close_t)(HANDLE);
static create_t t_create;
static rw_t t_read, t_write;
static info_t t_qif, t_sif;
static flush_t t_flush;
static close_t t_close;

static void xor_buf(BYTE *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] ^= XOR_KEY; }

static NTSTATUS WINAPI h_create(HANDLE *h, ACCESS_MASK a, OA *oa, IOSB *io, LARGE_INTEGER *al, ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    NTSTATUS st = t_create(h, a, oa, io, al, at, sh, d, o, ea, el);
    const USTR *n = oa ? oa->ObjectName : NULL;
    static const WCHAR tag[] = L"hooktest.vfs";
    size_t tl = sizeof tag / sizeof(WCHAR) - 1;
    if (st >= 0 && n && n->Buffer && n->Length / 2 >= tl && !memcmp(n->Buffer + n->Length / 2 - tl, tag, tl * 2)) {
        n_create++;
        g_vfs = *h;
    }
    return st;
}
static NTSTATUS WINAPI h_read(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    NTSTATUS st = t_read(h, ev, apc, ctx, io, buf, len, off, key);
    if (h && h == g_vfs) {
        n_read++;
        if (st >= 0 && st != 0x103) xor_buf(buf, io->Information);
    }
    return st;
}
static NTSTATUS WINAPI h_write(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    static BYTE enc[4096];
    if (h && h == g_vfs && len <= sizeof enc) {
        n_write++;
        memcpy(enc, buf, len);
        xor_buf(enc, len);
        buf = enc;
    }
    return t_write(h, ev, apc, ctx, io, buf, len, off, key);
}
static NTSTATUS WINAPI h_qif(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    NTSTATUS st = t_qif(h, io, buf, len, cls);
    if (h && h == g_vfs) {
        n_qif++;
        if (cls == 5 /* FileStandardInformation */ && st >= 0 && len >= 16) memcpy((BYTE *)buf + 8, &VIRT_SIZE, 8);
        if (cls == 18 /* FileAllInformation: Standard at 40 */ && (st >= 0 || st == (NTSTATUS)0x80000005) && len >= 56)
            memcpy((BYTE *)buf + 48, &VIRT_SIZE, 8);
    }
    return st;
}
static NTSTATUS WINAPI h_sif(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    if (h && h == g_vfs) n_sif++;
    if (cls == 10 /* FileRenameInformation */ && len >= 2 * sizeof(void *) + 4 && len <= sizeof g_ren) memcpy(g_ren, buf, len);
    return t_sif(h, io, buf, len, cls);
}
static NTSTATUS WINAPI h_flush(HANDLE h, IOSB *io)
{
    if (h && h == g_vfs) n_flush++;
    return t_flush(h, io);
}
static NTSTATUS WINAPI h_close(HANDLE h)
{
    if (h && h == g_vfs) { n_close++; g_vfs = NULL; }
    return t_close(h);
}

/* length of the whole instructions covering >= 5 bytes of the known export heads (syscall stubs, builtin thunks) */
static size_t head_len(const BYTE *p)
{
    size_t n = 0;
    while (n < 5) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;        /* mov r10, rcx */
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;   /* mov r64, r64 */
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;                   /* mov r32, r32 */
        else if (q[0] == 0xB8) n += 5;                                   /* mov eax, imm32 */
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

typedef struct { const char *name; void *hook; void **tramp; BYTE *fn; BYTE saved[16]; size_t len; } HOOK;
static HOOK hooks[] = {
    { "NtCreateFile", (void *)h_create, (void **)&t_create },
    { "NtReadFile", (void *)h_read, (void **)&t_read },
    { "NtWriteFile", (void *)h_write, (void **)&t_write },
    { "NtQueryInformationFile", (void *)h_qif, (void **)&t_qif },
    { "NtSetInformationFile", (void *)h_sif, (void **)&t_sif },
    { "NtFlushBuffersFile", (void *)h_flush, (void **)&t_flush },
    { "NtClose", (void *)h_close, (void **)&t_close },
};
#define NHOOKS (sizeof hooks / sizeof hooks[0])

/* a page within rel32 reach of ntdll: E9 lands on an absolute FF 25 relay (x64), trampolines jump back the same way */
static BYTE *alloc_near(HMODULE nt)
{
#ifdef _WIN64
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *p = NULL;
    for (int i = 0; i < 4096 && !p; i++, hint += 0x10000)
        p = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    return p;
#else
    (void)nt;
    return VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
#endif
}

static BYTE *put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
    return at + 14;
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
    return at + 5;
#endif
}

static int install(HMODULE nt, BYTE *page)
{
    for (size_t i = 0; i < NHOOKS; i++) {
        HOOK *k = &hooks[i];
        BYTE *slot = page + i * 64, *relay = slot + 32;
        k->fn = (BYTE *)GetProcAddress(nt, k->name);
        k->len = k->fn ? head_len(k->fn) : 0;
        if (!k->len) { printf("FAIL %s: unknown head %02x %02x %02x %02x\n", k->name, k->fn ? k->fn[0] : 0, k->fn ? k->fn[1] : 0, k->fn ? k->fn[2] : 0, k->fn ? k->fn[3] : 0); return 0; }
        /* trampoline: the moved instructions + a jump back past them */
        memcpy(slot, k->fn, k->len);
        put_jmp(slot + k->len, k->fn + k->len);
        *k->tramp = slot;
#ifdef _WIN64
        put_jmp(relay, k->hook);
        const BYTE *target = relay;
#else
        (void)relay;
        const BYTE *target = k->hook;
#endif
        int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)k->fn + 5);
        if (rel < INT32_MIN || rel > INT32_MAX) { printf("FAIL %s: relay out of reach\n", k->name); return 0; }
        int32_t r32 = (int32_t)rel;
        DWORD old = 0, tmp;
        if (!VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) { printf("FAIL %s: VirtualProtect\n", k->name); return 0; }
        memcpy(k->saved, k->fn, k->len);
        BYTE patch[16];
        memset(patch, 0x90, sizeof patch);
        patch[0] = 0xE9; memcpy(patch + 1, &r32, 4);
        memcpy(k->fn, patch, k->len);
        VirtualProtect(k->fn, k->len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), k->fn, k->len);
    }
    return 1;
}

static void uninstall(void)
{
    for (size_t i = 0; i < NHOOKS; i++) {
        HOOK *k = &hooks[i];
        DWORD old = 0, tmp;
        if (!k->fn || !k->len || !VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) continue;
        memcpy(k->fn, k->saved, k->len);
        VirtualProtect(k->fn, k->len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), k->fn, k->len);
    }
}

/* read-only memory for the OVERLAPPED: made writable at the fault, the call goes on */
static void *g_ro;
static int n_ro;
static LONG CALLBACK on_ro(EXCEPTION_POINTERS *e)
{
    DWORD old;
    if (!g_ro || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (void *)e->ExceptionRecord->ExceptionInformation[1] != g_ro) return EXCEPTION_CONTINUE_SEARCH;
    n_ro++;
    VirtualProtect(g_ro, sizeof(OVERLAPPED), PAGE_READWRITE, &old);
    return EXCEPTION_CONTINUE_EXECUTION;
}
int main(void)
{
    static const char plain[] = "Denuvo VFS payload 0123456789";
    const DWORD plen = sizeof plain - 1;
    WCHAR dir[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    wcscpy(path, dir);
    wcscat(path, L"hooktest.vfs");

    /* the "encrypted" container, written before hooking */
    BYTE enc[64];
    memcpy(enc, plain, plen);
    xor_buf(enc, plen);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, enc, plen, &n, NULL) && n == plen && CloseHandle(h));

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    BYTE *page = nt ? alloc_near(nt) : NULL;
    CHECK(page != NULL);
    if (!page || !install(nt, page)) { printf("NTDLL_FILE_HOOKS FAIL\n"); return 1; }

    h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && n_create == 1 && g_vfs == h);

    char buf[128] = { 0 };
    n = 0;
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == plen && !memcmp(buf, plain, plen) && n_read >= 1);

    LARGE_INTEGER sz = { 0 }, pos = { 0 };
    int q0 = n_qif;
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == VIRT_SIZE && n_qif > q0);

    BY_HANDLE_FILE_INFORMATION bhi;
    memset(&bhi, 0, sizeof bhi);
    q0 = n_qif;
    CHECK(GetFileInformationByHandle(h, &bhi) && bhi.nFileSizeLow == (DWORD)VIRT_SIZE && bhi.nFileSizeHigh == 0 && n_qif > q0);

    FILE_STANDARD_INFO fsi;
    memset(&fsi, 0, sizeof fsi);
    q0 = n_qif;
    CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &fsi, sizeof fsi) && fsi.EndOfFile.QuadPart == VIRT_SIZE && n_qif > q0);

    FILE_BASIC_INFO fbi;
    memset(&fbi, 0, sizeof fbi);
    q0 = n_qif;
    CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof fbi) && fbi.LastWriteTime.QuadPart != 0 && n_qif > q0);

    /* FILE_END goes by the size the hook reports */
    CHECK(SetFilePointerEx(h, (LARGE_INTEGER){ .QuadPart = 0 }, &pos, FILE_END) && pos.QuadPart == VIRT_SIZE);
    int s0 = n_sif;
    CHECK(SetFilePointerEx(h, (LARGE_INTEGER){ .QuadPart = plen }, &pos, FILE_BEGIN) && pos.QuadPart == plen && n_sif > s0);

    n = 0;
    CHECK(WriteFile(h, "XYZ", 3, &n, NULL) && n == 3 && n_write == 1);
    CHECK(SetFilePointerEx(h, (LARGE_INTEGER){ .QuadPart = 0 }, NULL, FILE_BEGIN));
    memset(buf, 0, sizeof buf);
    n = 0;
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == plen + 3 && !memcmp(buf, plain, plen) && !memcmp(buf + plen, "XYZ", 3));

    s0 = n_sif;
    memset(&fbi, 0, sizeof fbi);   /* all zero: change nothing */
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &fbi, sizeof fbi) && n_sif > s0);

    /* ReadFile over the hook stores STATUS_PENDING itself: an OVERLAPPED in read-only memory raises (OVR-5: as ever, Windows is not asked) */
    {
        DWORD old;
        void *veh = AddVectoredExceptionHandler(1, on_ro);
        g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_ro && VirtualProtect(g_ro, 4096, PAGE_READONLY, &old));
        CHECK(ReadFile(h, buf, 4, &n, g_ro) && n == 4 && n_ro == 1);
        RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_ro, 0, MEM_RELEASE);
    }

    CHECK(FlushFileBuffers(h) && n_flush == 1);
    CHECK(CloseHandle(h) && n_close == 1 && g_vfs == NULL);
    /* TRUNCATE_EXISTING wants GENERIC_WRITE before any system call, the file keeps its content (bug: with GENERIC_ALL it was emptied; read below) */
    const int c0 = n_create;
    SetLastError(0);
    CHECK(CreateFileW(path, GENERIC_ALL, 0, NULL, TRUNCATE_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER && n_create == c0);

    /* a rename: the hook gets the whole counted NT path, whatever the program wrote as FileNameLength (here the number of characters) */
    {
        struct { DWORD flags; HANDLE root; DWORD len; WCHAR name[MAX_PATH + 32]; } ri = { 0 };
        WCHAR from[MAX_PATH + 32], want[MAX_PATH + 40];
        const size_t at = 2 * sizeof(void *);
        swprintf(from, MAX_PATH + 32, L"%lsren1.tmp", dir);
        ri.len = (DWORD)swprintf(ri.name, MAX_PATH + 32, L"%lsren2.tmp", dir);
        swprintf(want, MAX_PATH + 40, L"\\??\\%ls", ri.name);
        h = CreateFileW(from, DELETE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && SetFileInformationByHandle(h, FileRenameInfo, &ri, sizeof ri));
        CHECK(*(DWORD *)(g_ren + at) == wcslen(want) * 2 && !memcmp(g_ren + at + 4, want, wcslen(want) * 2));
        CHECK(GetFileAttributesW(ri.name) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(from) == INVALID_FILE_ATTRIBUTES);
        CloseHandle(h);
    }

    uninstall();
    for (size_t i = 0; i < NHOOKS; i++) CHECK(!memcmp(hooks[i].fn, hooks[i].saved, hooks[i].len));

    /* restored: no more calls through the trampolines, and the data on disk is the encrypted form */
    int before = n_create + n_read + n_close;
    h = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    memset(buf, 0, sizeof buf);
    n = 0;
    CHECK(h != INVALID_HANDLE_VALUE && ReadFile(h, buf, sizeof buf, &n, NULL) && n == plen + 3);
    memcpy(enc + plen, "XYZ", 3);
    xor_buf(enc + plen, 3);
    CHECK(!memcmp(buf, enc, plen + 3));
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == plen + 3);
    CHECK(CloseHandle(h) && n_create + n_read + n_close == before);
    CHECK(DeleteFileW(path));
    VirtualFree(page, 0, MEM_RELEASE);

    if (fails) { printf("NTDLL_FILE_HOOKS FAIL (%d)\n", fails); return 1; }
    printf("NTDLL_FILE_HOOKS OK\n");
    return 0;
}
