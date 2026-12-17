/* Wave 1050: a program's hook on an ntdll export (ARC Raiders' runtime.dll: "90 E9 rel32" on NtCreateFile, NtReadFile,
 * NtClose, ...) is called by the Win32 file APIs from inside kernelbase.dll as on Windows: its return address is in
 * kernelbase's MEM_IMAGE, and on x64 kernelbase's .pdata covers it and unwinds through it to the Win32 caller
 * (bug: the call came straight from Titania's ELF, outside every module, with no unwind data). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *create_t)(HANDLE *, ACCESS_MASK, void *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *read_t)(HANDLE, HANDLE, void *, void *, void *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *close_t)(HANDLE);
static create_t t_create;
static read_t t_read;
static close_t t_close;
static HMODULE kb;
static volatile LONG n_create, n_read, n_close, n_bad;

#ifdef _WIN64
/* from this function's frame: hook -> kernelbase's call site (ret) -> kernelbase's caller, never kernelbase again */
static __attribute__((noinline)) int unwind_ok(void *ret)
{
    CONTEXT c;
    RtlCaptureContext(&c);
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew);
    DWORD64 lo = (DWORD64)kb, hi = lo + nth->OptionalHeader.SizeOfImage;
    for (int i = 0; i < 3; i++) {
        DWORD64 base = 0, frame = 0;
        void *hd = NULL;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { printf("FAIL unwind %d: no RUNTIME_FUNCTION at %p\n", i, (void *)c.Rip); return 0; }
        if (i == 2 && base != lo) { printf("FAIL unwind: kernelbase frame's image base %p\n", (void *)base); return 0; }
        DWORD64 sp = c.Rsp;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
        if (c.Rsp <= sp) { printf("FAIL unwind %d: rsp %p -> %p\n", i, (void *)sp, (void *)c.Rsp); return 0; }
        if (i == 1 && c.Rip != (DWORD64)ret) { printf("FAIL unwind: hook returns to %p, not %p\n", (void *)c.Rip, ret); return 0; }
    }
    if (!c.Rip || (c.Rip >= lo && c.Rip < hi)) { printf("FAIL unwind: kernelbase's frame unwinds to %p\n", (void *)c.Rip); return 0; }
    return 1;
}
#endif

/* the hook's return address: kernelbase's MEM_IMAGE (x64: with a RUNTIME_FUNCTION of kernelbase that unwinds) */
static __attribute__((noinline)) void check_caller(void *ret, const char *what)
{
    HMODULE m = NULL;
    MEMORY_BASIC_INFORMATION mbi = {0};
    int ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)ret, &m) && m == kb;
    if (!ok) printf("FAIL %s: return address %p is in module %p, not kernelbase %p\n", what, ret, (void *)m, (void *)kb);
    if (!VirtualQuery(ret, &mbi, sizeof mbi) || mbi.Type != MEM_IMAGE) {
        printf("FAIL %s: return address %p type 0x%lx\n", what, ret, (unsigned long)mbi.Type);
        ok = 0;
    }
#ifdef _WIN64
    DWORD64 base = 0;
    if (!RtlLookupFunctionEntry((DWORD64)ret, &base, NULL) || base != (DWORD64)kb) {
        printf("FAIL %s: no kernelbase RUNTIME_FUNCTION for %p (base %p)\n", what, ret, (void *)base);
        ok = 0;
    }
#endif
    if (!ok) InterlockedIncrement(&n_bad);
}

static NTSTATUS WINAPI h_create(HANDLE *h, ACCESS_MASK a, void *oa, void *io, LARGE_INTEGER *al, ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    void *ret = __builtin_return_address(0);
    InterlockedIncrement(&n_create);
    check_caller(ret, "NtCreateFile");
#ifdef _WIN64
    if (!unwind_ok(ret)) InterlockedIncrement(&n_bad);
#endif
    return t_create(h, a, oa, io, al, at, sh, d, o, ea, el);
}
static NTSTATUS WINAPI h_read(HANDLE h, HANDLE ev, void *apc, void *ctx, void *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    InterlockedIncrement(&n_read);
    check_caller(__builtin_return_address(0), "NtReadFile");
    return t_read(h, ev, apc, ctx, io, buf, len, off, key);
}
static NTSTATUS WINAPI h_close(HANDLE h)
{
    InterlockedIncrement(&n_close);
    check_caller(__builtin_return_address(0), "NtClose");
    return t_close(h);
}

/* whole instructions covering >= need bytes of the known export heads (syscall stubs, builtin thunks) */
static size_t head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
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
    { "NtClose", (void *)h_close, (void **)&t_close },
};
#define NHOOKS (sizeof hooks / sizeof hooks[0])

static BYTE *put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);   /* jmp [rip]; dq to */
    return at + 14;
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
    return at + 5;
#endif
}

/* x64: Denuvo's "90 E9 rel32" to a relay page within rel32 reach of ntdll; i386: E9 rel32 to the hook */
static int install(HMODULE nt)
{
#ifdef _WIN64
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 1;
#else
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 0;
#endif
    if (!page) { printf("FAIL: no hook page\n"); return 0; }
    for (size_t i = 0; i < NHOOKS; i++) {
        HOOK *k = &hooks[i];
        BYTE *slot = page + i * 64, *relay = slot + 32;
        k->fn = (BYTE *)GetProcAddress(nt, k->name);
        k->len = k->fn ? head_len(k->fn, pre + 5) : 0;
        if (!k->len) { printf("FAIL %s: unknown head\n", k->name); return 0; }
        memcpy(slot, k->fn, k->len);   /* trampoline: the moved instructions + a jump back past them */
        put_jmp(slot + k->len, k->fn + k->len);
        *k->tramp = slot;
#ifdef _WIN64
        put_jmp(relay, k->hook);
        const BYTE *target = relay;
#else
        (void)relay;
        const BYTE *target = k->hook;
#endif
        int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)k->fn + pre + 5);
        if (rel < INT32_MIN || rel > INT32_MAX) { printf("FAIL %s: relay out of reach\n", k->name); return 0; }
        int32_t r32 = (int32_t)rel;
        DWORD old = 0, tmp;
        if (!VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) { printf("FAIL %s: VirtualProtect\n", k->name); return 0; }
        memcpy(k->saved, k->fn, k->len);
        BYTE patch[16];
        memset(patch, 0x90, sizeof patch);
        patch[pre] = 0xE9;
        memcpy(patch + pre + 1, &r32, 4);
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
        if (!k->len || !VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) continue;
        memcpy(k->fn, k->saved, k->len);
        VirtualProtect(k->fn, k->len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), k->fn, k->len);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    kb = GetModuleHandleW(L"kernelbase.dll");
    CHECK(nt && kb);
    if (!nt || !kb || !install(nt)) { printf("WAVE_1050 FAILED\n"); return 1; }

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD dn = GetTempPathW(MAX_PATH, dir);
    CHECK(dn && dn < MAX_PATH - 32);
    wsprintfW(path, L"%swave1050_kb_%lu.tmp", dir, GetCurrentProcessId());

    /* success: create, write, reopen, read back */
    static const char data[] = "kernelbase calls ntdll";
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    DWORD n = 0;
    CHECK(WriteFile(h, data, sizeof data, &n, NULL) && n == sizeof data);
    CHECK(CloseHandle(h));
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    char buf[64] = {0};
    n = 0;
    CHECK(ReadFile(h, buf, sizeof buf, &n, NULL) && n == sizeof data && !memcmp(buf, data, sizeof data));
    CHECK(CloseHandle(h));
    LONG creates = n_create, reads = n_read, closes = n_close;
    CHECK(creates >= 2 && reads >= 1 && closes >= 2);

    /* failure: a missing file's status comes back through the hook */
    WCHAR missing[MAX_PATH];
    wsprintfW(missing, L"%swave1050_kb_missing_%lu.tmp", dir, GetCurrentProcessId());
    SetLastError(0);
    h = CreateFileW(missing, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(n_create > creates);

    /* misuse: closing a handle that is not open */
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(CloseHandle(dup));
    SetLastError(0);
    CHECK(!CloseHandle(dup) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(n_close > closes + 1);

    uninstall();
    CHECK(DeleteFileW(path));
    CHECK(n_bad == 0);
    if (fails) { printf("WAVE_1050 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1050 OK\n");
    return 0;
}
