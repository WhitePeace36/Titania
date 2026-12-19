/* Wave 1254: ARC Raiders TITANIA_DEBUG>=1 overlapped-I/O diagnostic traces (x64 + i386):
 *  1. Unhooked IOCP-bound NtReadFile + GetOverlappedResult(TRUE) -> nt_io_done + ov_res.
 *  2. Hooked ntdll!NtReadFile + IOCP-bound ReadFile(OVERLAPPED) + GetOverlappedResult(TRUE) -> rw_nt_ov + nt_io_done + ov_res.
 *  3. Zero-wait GetOverlappedResult(FALSE) cap (32) stays separate from blocking wait=1000 GetOverlappedResultEx (256).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
typedef NTSTATUS (WINAPI *nt_read_t)(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, LARGE_INTEGER *, ULONG *);

static nt_read_t g_orig_nt_read;
static volatile LONG g_hook_hits;

static NTSTATUS WINAPI hook_nt_read(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    InterlockedIncrement(&g_hook_hits);
    return g_orig_nt_read(h, ev, apc, ctx, io, buf, len, off, key);
}

static size_t head_len(const BYTE *p)
{
    size_t n = 0;
    while (n < 5) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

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

static void put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
#endif
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_read_t pNtReadFile = (nt_read_t)(void *)GetProcAddress(nt, "NtReadFile");
    CHECK(pNtReadFile != NULL);
    if (!pNtReadFile) return 1;

    char path[MAX_PATH];
    snprintf(path, sizeof path, "w1254_%lu.bin", (unsigned long)GetCurrentProcessId());
    static const char payload[64] = "0123456789ABCDEFarc_ov_diag_test_payload_wave_1254_64bytes_end!";
    HANDLE hw = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE);
    DWORD w = 0;
    CHECK(WriteFile(hw, payload, sizeof payload, &w, NULL) && w == sizeof payload);
    CloseHandle(hw);

    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    HANDLE iocp = CreateIoCompletionPort(h, NULL, 0x1254, 1);
    CHECK(iocp != NULL);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);

    /* 1. Unhooked IOCP-bound NtReadFile + GetOverlappedResult(TRUE) */
    char buf1[32] = { 0 };
    OVERLAPPED ov1;
    memset(&ov1, 0, sizeof ov1);
    ov1.hEvent = ev;
    LARGE_INTEGER off1;
    off1.QuadPart = 0;
    NTSTATUS st = pNtReadFile(h, ev, NULL, &ov1, (IOSB *)&ov1, buf1, 32, &off1, NULL);
    CHECK(st == 0 || st == 0x103);
    DWORD got = 0;
    BOOL ok = GetOverlappedResult(h, &ov1, &got, TRUE);
    CHECK(ok && got == 32 && GetLastError() == 0);
    CHECK(memcmp(buf1, payload, 32) == 0);
    DWORD qbytes = 0;
    ULONG_PTR qkey = 0;
    OVERLAPPED *qov = NULL;
    CHECK(GetQueuedCompletionStatus(iocp, &qbytes, &qkey, &qov, 2000));
    CHECK(qbytes == 32 && qkey == 0x1254 && qov == &ov1);

    /* 2. Hook ntdll!NtReadFile + ReadFile(OVERLAPPED) + GetOverlappedResult(TRUE) */
    BYTE *fn = (BYTE *)(void *)pNtReadFile;
    BYTE *page = alloc_near(nt);
    size_t hlen = head_len(fn);
    CHECK(page != NULL && hlen >= 5 && hlen <= 16);
    if (page && hlen >= 5 && hlen <= 16) {
        BYTE saved[16];
        memcpy(saved, fn, hlen);
        memcpy(page, fn, hlen);
        put_jmp(page + hlen, fn + hlen);
        g_orig_nt_read = (nt_read_t)(void *)page;
#ifdef _WIN64
        BYTE *relay = page + 32;
        put_jmp(relay, (const void *)hook_nt_read);
        const BYTE *target = relay;
#else
        const BYTE *target = (const BYTE *)(const void *)hook_nt_read;
#endif
        int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)fn + 5);
        CHECK(rel >= INT32_MIN && rel <= INT32_MAX);
        DWORD oldp = 0;
        CHECK(VirtualProtect(fn, hlen, PAGE_EXECUTE_READWRITE, &oldp));
        int32_t rel32 = (int32_t)rel;
        fn[0] = 0xE9;
        memcpy(fn + 1, &rel32, 4);
        for (size_t j = 5; j < hlen; j++) fn[j] = 0x90;
        FlushInstructionCache(GetCurrentProcess(), fn, hlen);

        ResetEvent(ev);
        char buf2[32] = { 0 };
        OVERLAPPED ov2;
        memset(&ov2, 0, sizeof ov2);
        ov2.Offset = 16;
        ov2.hEvent = ev;
        BOOL rok = ReadFile(h, buf2, 32, NULL, &ov2);
        CHECK(rok || GetLastError() == ERROR_IO_PENDING);
        CHECK(g_hook_hits >= 1);
        got = 0;
        ok = GetOverlappedResult(h, &ov2, &got, TRUE);
        CHECK(ok && got == 32 && GetLastError() == 0);
        CHECK(memcmp(buf2, payload + 16, 32) == 0);
        qbytes = 0; qkey = 0; qov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &qbytes, &qkey, &qov, 2000));
        CHECK(qbytes == 32 && qkey == 0x1254 && qov == &ov2);

        memcpy(fn, saved, hlen);
        FlushInstructionCache(GetCurrentProcess(), fn, hlen);
        VirtualProtect(fn, hlen, oldp, &oldp);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 3. Polling cap (32 for ms==0) must not starve blocking wait (256 for ms!=0) */
    for (int i = 0; i < 40; i++) {
        got = 0;
        CHECK(GetOverlappedResult(h, &ov1, &got, FALSE) && got == 32);
    }
    got = 0;
    CHECK(GetOverlappedResultEx(h, &ov1, &got, 1000, FALSE) && got == 32);

    CloseHandle(ev);
    CloseHandle(iocp);
    CloseHandle(h);
    DeleteFileA(path);

    if (fails) { printf("WAVE_1254 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1254 OK\n");
    return 0;
}
