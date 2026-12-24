/* Wave 941: OBJECT_ATTRIBUTES.RootDirectory (DIR_KIND) across NT syscalls, \??\Nsi / \Device\Nsi,
 * and NtQueryObject(ObjectNameInformation) for directory handles. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID SD, SQOS; } OA;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB;
typedef struct { USTR Name; USTR TypeName; } OBJ_DIR_INFO;

#define OBJ_CASE_INSENSITIVE 0x40u
#define ST_OK                ((NTSTATUS)0x00000000)
#define ST_TYPE_MISMATCH     ((NTSTATUS)0xC0000024)
#define ST_NAME_COLLISION    ((NTSTATUS)0xC0000035)
#define ST_PATH_SYNTAX_BAD   ((NTSTATUS)0xC000003B)

static void init_us(USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA *oa, HANDLE root, USTR *us, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = attrs;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll missing");
    if (!nt) return 1;

    NTSTATUS (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    NTSTATUS (WINAPI *pNtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *) =
        (void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    NTSTATUS (WINAPI *pNtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    NTSTATUS (WINAPI *pNtQuerySymbolicLinkObject)(HANDLE, USTR *, ULONG *) =
        (void *)GetProcAddress(nt, "NtQuerySymbolicLinkObject");
    NTSTATUS (WINAPI *pNtCreateFile)(HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG) =
        (void *)GetProcAddress(nt, "NtCreateFile");
    NTSTATUS (WINAPI *pNtOpenFile)(HANDLE *, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG) =
        (void *)GetProcAddress(nt, "NtOpenFile");
    NTSTATUS (WINAPI *pNtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB *, PVOID, ULONG, LARGE_INTEGER *, ULONG *) =
        (void *)GetProcAddress(nt, "NtReadFile");
    NTSTATUS (WINAPI *pNtCreateNamedPipeFile)(HANDLE *, ULONG, OA *, IOSB *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *) =
        (void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    NTSTATUS (WINAPI *pNtOpenKey)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenKey");
    NTSTATUS (WINAPI *pNtCreateEvent)(HANDLE *, ACCESS_MASK, OA *, ULONG, BOOLEAN) =
        (void *)GetProcAddress(nt, "NtCreateEvent");
    NTSTATUS (WINAPI *pNtOpenEvent)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenEvent");
    NTSTATUS (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA *, ULONG) =
        (void *)GetProcAddress(nt, "NtCreateIoCompletion");
    NTSTATUS (WINAPI *pNtOpenIoCompletion)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenIoCompletion");
    NTSTATUS (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    NTSTATUS (WINAPI *pNtCreatePort)(HANDLE *, OA *, ULONG, ULONG, ULONG) =
        (void *)GetProcAddress(nt, "NtCreatePort");
#ifdef _WIN64
#define PART_NODE(...) , __VA_ARGS__
#else   /* x86 has four arguments (tests/conformance/windows-26100-i386-pops.tsv) */
#define PART_NODE(...)
#endif
    NTSTATUS (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OA * PART_NODE(ULONG)) =
        (void *)GetProcAddress(nt, "NtCreatePartition");
    NTSTATUS (WINAPI *pNtOpenPartition)(HANDLE *, ACCESS_MASK, OA *) =
        (void *)GetProcAddress(nt, "NtOpenPartition");
    NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, ULONG *) =
        (void *)GetProcAddress(nt, "NtQueryObject");
    NTSTATUS (WINAPI *pNtClose)(HANDLE) =
        (void *)GetProcAddress(nt, "NtClose");

    CHECK(pNtOpenDirectoryObject && pNtOpenFile && pNtCreateFile && pNtOpenKey &&
          pNtCreateEvent && pNtOpenEvent && pNtCreateIoCompletion && pNtOpenIoCompletion &&
          pNtQueryObject && pNtClose, "missing core ntdll exports");

    /* 1. Open \ , \Device , \?? , \BaseNamedObjects and verify NtQueryObject(ObjectNameInformation) */
    struct { const WCHAR *path; HANDLE h; } dirs[4] = {
        { L"\\", NULL },
        { L"\\Device", NULL },
        { L"\\??", NULL },
        { L"\\BaseNamedObjects", NULL },
    };
    for (int i = 0; i < 4; i++) {
        USTR us; OA oa;
        init_us(&us, dirs[i].path);
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtOpenDirectoryObject(&dirs[i].h, 0x0003 /* QUERY|TRAVERSE */, &oa);
        CHECK(st == ST_OK && dirs[i].h != NULL, "NtOpenDirectoryObject(%ls) = 0x%08lx", dirs[i].path, (unsigned long)st);

        BYTE buf[512]; ULONG rl = 0;
        memset(buf, 0, sizeof buf);
        st = pNtQueryObject(dirs[i].h, 1 /* ObjectNameInformation */, buf, sizeof buf, &rl);
        USTR *nm = (USTR *)buf;
        CHECK(st == ST_OK, "NtQueryObject(%ls, Name) = 0x%08lx", dirs[i].path, (unsigned long)st);
        CHECK(st == ST_OK && nm->Length == wcslen(dirs[i].path) * sizeof(WCHAR) &&
              memcmp(nm->Buffer, dirs[i].path, nm->Length) == 0,
              "NtQueryObject(%ls) mismatch got '%.*ls'", dirs[i].path, (int)(nm->Length / 2), nm->Buffer ? nm->Buffer : L"");
    }
    HANDLE hRoot = dirs[0].h, hDev = dirs[1].h, hDos = dirs[2].h, hBno = dirs[3].h;

    /* 2. RootDirectory=\Device + "HarddiskVolume1\\", "HarddiskVolume2\\", "HarddiskVolume1" (THE FINALS pattern) */
    {
        USTR us; OA oa; IOSB io = {0}; HANDLE hf = NULL;
        init_us(&us, L"HarddiskVolume1\\");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtOpenFile(&hf, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0x20 /* SYNCHRONOUS_IO_NONALERT */);
        CHECK(st == ST_OK && hf != NULL, "NtOpenFile(\\Device, HarddiskVolume1\\) = 0x%08lx", (unsigned long)st);
        if (hf) pNtClose(hf);

        hf = NULL;
        init_us(&us, L"HarddiskVolume2\\");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenFile(&hf, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0x20);
        CHECK(st == ST_OK && hf != NULL, "NtOpenFile(\\Device, HarddiskVolume2\\) = 0x%08lx", (unsigned long)st);
        if (hf) pNtClose(hf);

        hf = NULL;
        init_us(&us, L"HarddiskVolume1");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenFile(&hf, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20);
        CHECK(st == ST_OK && hf != NULL, "NtOpenFile(\\Device, HarddiskVolume1) = 0x%08lx", (unsigned long)st);
        if (hf) pNtClose(hf);

        /* Edge cases: empty ObjectName -> TYPE_MISMATCH, leading '\' -> PATH_SYNTAX_BAD */
        hf = NULL;
        init_us(&us, L"");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenFile(&hf, FILE_READ_ATTRIBUTES, &oa, &io, FILE_SHARE_READ, 0);
        CHECK(st == ST_TYPE_MISMATCH, "NtOpenFile(\\Device, empty) = 0x%08lx", (unsigned long)st);

        hf = NULL;
        init_us(&us, L"\\HarddiskVolume1\\");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenFile(&hf, FILE_READ_ATTRIBUTES, &oa, &io, FILE_SHARE_READ, 0);
        CHECK(st == ST_PATH_SYNTAX_BAD, "NtOpenFile(\\Device, \\HarddiskVolume1\\) = 0x%08lx", (unsigned long)st);
    }

    /* 3. RootDirectory=\ + "Registry\\Machine\\Software" */
    {
        USTR us; OA oa; HANDLE hk = NULL;
        init_us(&us, L"Registry\\Machine\\Software");
        init_oa(&oa, hRoot, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtOpenKey(&hk, KEY_READ, &oa);
        CHECK(st == ST_OK && hk != NULL, "NtOpenKey(\\, Registry\\Machine\\Software) = 0x%08lx", (unsigned long)st);
        if (hk) pNtClose(hk);
    }

    /* 4. RootDirectory=\ + "BaseNamedObjects\\Wave941Ev" */
    {
        USTR us; OA oa; HANDLE he1 = NULL, he2 = NULL;
        init_us(&us, L"BaseNamedObjects\\Wave941Ev");
        init_oa(&oa, hRoot, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtCreateEvent(&he1, EVENT_ALL_ACCESS, &oa, 1, FALSE);
        CHECK(st == ST_OK && he1 != NULL, "NtCreateEvent(\\, BaseNamedObjects\\Wave941Ev) = 0x%08lx", (unsigned long)st);

        init_us(&us, L"\\BaseNamedObjects\\Wave941Ev");
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenEvent(&he2, EVENT_ALL_ACCESS, &oa);
        CHECK(st == ST_OK && he2 != NULL, "NtOpenEvent(\\BaseNamedObjects\\Wave941Ev) = 0x%08lx", (unsigned long)st);
        if (he2) pNtClose(he2);
        if (he1) pNtClose(he1);
    }

    /* 5. RootDirectory=\Device + "NamedPipe\\Wave941Pipe" */
    if (pNtCreateNamedPipeFile) {
        USTR us; OA oa; IOSB io = {0}; HANDLE hp_srv = NULL, hp_cli = NULL;
        LARGE_INTEGER to; to.QuadPart = -10000000LL;
        init_us(&us, L"NamedPipe\\Wave941Pipe");
        init_oa(&oa, hDev, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtCreateNamedPipeFile(&hp_srv, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                                             &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                             2 /* FILE_CREATE */, 0x20, 0, 0, 0, 4, 4096, 4096, &to);
        CHECK(st == ST_OK && hp_srv != NULL, "NtCreateNamedPipeFile(\\Device, NamedPipe\\Wave941Pipe) = 0x%08lx", (unsigned long)st);

        if (hp_srv) {
            st = pNtOpenFile(&hp_cli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                             &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20);
            CHECK(st == ST_OK && hp_cli != NULL, "NtOpenFile(\\Device, NamedPipe\\Wave941Pipe) = 0x%08lx", (unsigned long)st);
            if (hp_cli) pNtClose(hp_cli);
            pNtClose(hp_srv);
        }
    }

    /* 6. RootDirectory=\BaseNamedObjects + NtCreateIoCompletion / NtOpenIoCompletion / WCP / Port / Partition */
    {
        USTR us; OA oa; HANDLE hi1 = NULL, hi2 = NULL;
        init_us(&us, L"Wave941Iocp");
        init_oa(&oa, hBno, &us, OBJ_CASE_INSENSITIVE);
        NTSTATUS st = pNtCreateIoCompletion(&hi1, 0x1F0003 /* IO_COMPLETION_ALL_ACCESS */, &oa, 0);
        CHECK(st == ST_OK && hi1 != NULL, "NtCreateIoCompletion(\\BaseNamedObjects, Wave941Iocp) = 0x%08lx", (unsigned long)st);

        init_us(&us, L"\\BaseNamedObjects\\Wave941Iocp");
        init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
        st = pNtOpenIoCompletion(&hi2, 0x1F0003, &oa);
        CHECK(st == ST_OK && hi2 != NULL, "NtOpenIoCompletion(\\BaseNamedObjects\\Wave941Iocp) = 0x%08lx", (unsigned long)st);
        if (hi2) pNtClose(hi2);
        if (hi1) pNtClose(hi1);

        if (pNtCreateWaitCompletionPacket) {
            HANDLE hw1 = NULL, hw2 = NULL;
            init_us(&us, L"Wave941Wcp");
            init_oa(&oa, hBno, &us, OBJ_CASE_INSENSITIVE);
            st = pNtCreateWaitCompletionPacket(&hw1, MAXIMUM_ALLOWED, &oa);
            CHECK(st == ST_OK && hw1 != NULL, "NtCreateWaitCompletionPacket(\\BaseNamedObjects, Wave941Wcp) = 0x%08lx", (unsigned long)st);
            init_us(&us, L"\\BaseNamedObjects\\Wave941Wcp");
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
            st = pNtCreateWaitCompletionPacket(&hw2, MAXIMUM_ALLOWED, &oa);
            CHECK(st == ST_NAME_COLLISION, "NtCreateWaitCompletionPacket dup = 0x%08lx", (unsigned long)st);
            if (hw2) pNtClose(hw2);
            if (hw1) pNtClose(hw1);
        }

        if (pNtCreatePort) {
            HANDLE hp1 = NULL, hp2 = NULL;
            init_us(&us, L"Wave941Port");
            init_oa(&oa, hBno, &us, OBJ_CASE_INSENSITIVE);
            st = pNtCreatePort(&hp1, &oa, 64, 256, 0);
            CHECK(st == ST_OK && hp1 != NULL, "NtCreatePort(\\BaseNamedObjects, Wave941Port) = 0x%08lx", (unsigned long)st);
            init_us(&us, L"\\BaseNamedObjects\\Wave941Port");
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
            st = pNtCreatePort(&hp2, &oa, 64, 256, 0);
            CHECK(st == ST_NAME_COLLISION, "NtCreatePort dup = 0x%08lx", (unsigned long)st);
            if (hp2) pNtClose(hp2);
            if (hp1) pNtClose(hp1);
        }

        if (pNtCreatePartition && pNtOpenPartition) {
            HANDLE hpt1 = NULL, hpt2 = NULL;
            init_us(&us, L"Wave941Part");
            init_oa(&oa, hBno, &us, OBJ_CASE_INSENSITIVE);
            st = pNtCreatePartition(NULL, &hpt1, MAXIMUM_ALLOWED, &oa PART_NODE(0xFFFFFFFFu));
            CHECK(st == ST_OK && hpt1 != NULL, "NtCreatePartition(\\BaseNamedObjects, Wave941Part) = 0x%08lx", (unsigned long)st);
            init_us(&us, L"\\BaseNamedObjects\\Wave941Part");
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
            st = pNtOpenPartition(&hpt2, MAXIMUM_ALLOWED, &oa);
            CHECK(st == ST_OK && hpt2 != NULL, "NtOpenPartition(\\BaseNamedObjects\\Wave941Part) = 0x%08lx", (unsigned long)st);
            if (hpt2) pNtClose(hpt2);
            if (hpt1) pNtClose(hpt1);
        }
    }

    /* 7. \??\Nsi and \Device\Nsi (absolute + RootDirectory-relative + symlink + \Device enum) */
    {
        const WCHAR *paths[2] = { L"\\??\\Nsi", L"\\Device\\Nsi" };
        for (int i = 0; i < 2; i++) {
            USTR us; OA oa; IOSB io = {0}; HANDLE hn = NULL;
            init_us(&us, paths[i]);
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
            NTSTATUS st = pNtCreateFile(&hn, 0x100080 /* SYNCHRONIZE|FILE_READ_ATTRIBUTES */, &oa, &io,
                                        NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
            CHECK(st == ST_OK && hn != NULL, "NtCreateFile(%ls) = 0x%08lx", paths[i], (unsigned long)st);
            if (hn) {
                /* Stale ERROR_IO_PENDING (997) must not cause ReadFile/WriteFile/NtReadFile/FlushFileBuffers to hang or leak 997 */
                BYTE rbuf[16]; DWORD got = 123;
                SetLastError(997);
                CHECK(!ReadFile(hn, rbuf, sizeof rbuf, &got, NULL) && GetLastError() == ERROR_INVALID_FUNCTION && got == 0,
                      "ReadFile(%ls) gle=%lu got=%lu", paths[i], (unsigned long)GetLastError(), (unsigned long)got);
                SetLastError(997);
                CHECK(!WriteFile(hn, rbuf, sizeof rbuf, &got, NULL) && GetLastError() == ERROR_INVALID_FUNCTION && got == 0,
                      "WriteFile(%ls) gle=%lu got=%lu", paths[i], (unsigned long)GetLastError(), (unsigned long)got);
                SetLastError(997);
                CHECK(!FlushFileBuffers(hn) && GetLastError() == ERROR_INVALID_FUNCTION,
                      "FlushFileBuffers(%ls) gle=%lu", paths[i], (unsigned long)GetLastError());
                if (pNtReadFile) {
                    IOSB rio = {0}; LARGE_INTEGER off; off.QuadPart = 0;
                    SetLastError(997);
                    NTSTATUS rst = pNtReadFile(hn, NULL, NULL, NULL, &rio, rbuf, sizeof rbuf, &off, NULL);
                    CHECK(rst == (NTSTATUS)0xC0000010, "NtReadFile(%ls, off=0) = 0x%08lx", paths[i], (unsigned long)rst);
                }
                pNtClose(hn);
            }
        }

        /* RootDirectory-relative Nsi opens */
        HANDLE roots[2] = { hDev, hDos };
        for (int i = 0; i < 2; i++) {
            USTR us; OA oa; IOSB io = {0}; HANDLE hn = NULL;
            init_us(&us, L"Nsi");
            init_oa(&oa, roots[i], &us, OBJ_CASE_INSENSITIVE);
            NTSTATUS st = pNtOpenFile(&hn, 0x100080, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            CHECK(st == ST_OK && hn != NULL, "NtOpenFile(root[%d], Nsi) = 0x%08lx", i, (unsigned long)st);
            if (hn) pNtClose(hn);
        }

        /* \??\Nsi symlink target == \Device\Nsi */
        if (pNtOpenSymbolicLinkObject && pNtQuerySymbolicLinkObject) {
            USTR us; OA oa; HANDLE hl = NULL;
            init_us(&us, L"\\??\\Nsi");
            init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE);
            NTSTATUS st = pNtOpenSymbolicLinkObject(&hl, 1 /* SYMBOLIC_LINK_QUERY */, &oa);
            CHECK(st == ST_OK && hl != NULL, "NtOpenSymbolicLinkObject(\\??\\Nsi) = 0x%08lx", (unsigned long)st);
            if (hl) {
                WCHAR tbuf[128] = {0};
                USTR tgt = { 0, sizeof tbuf, tbuf };
                ULONG rl = 0;
                st = pNtQuerySymbolicLinkObject(hl, &tgt, &rl);
                CHECK(st == ST_OK && tgt.Length == 11 * sizeof(WCHAR) &&
                      memcmp(tgt.Buffer, L"\\Device\\Nsi", tgt.Length) == 0,
                      "NtQuerySymbolicLinkObject(\\??\\Nsi) st=0x%08lx got '%.*ls'", (unsigned long)st, (int)(tgt.Length / 2), tgt.Buffer);
                pNtClose(hl);
            }
        }

        /* \Device directory lists both Nsi and Afd */
        if (pNtQueryDirectoryObject) {
            BYTE buf[4096]; ULONG ctx = 0, rl = 0;
            int found_nsi = 0, found_afd = 0;
            NTSTATUS st = pNtQueryDirectoryObject(hDev, buf, sizeof buf, FALSE, TRUE, &ctx, &rl);
            CHECK(st == ST_OK || st == 0x105 /* STATUS_MORE_ENTRIES */, "NtQueryDirectoryObject(\\Device) = 0x%08lx", (unsigned long)st);
            OBJ_DIR_INFO *e = (OBJ_DIR_INFO *)buf;
            while (e->Name.Buffer) {
                if (e->Name.Length == 6 && memcmp(e->Name.Buffer, L"Nsi", 6) == 0) found_nsi = 1;
                if (e->Name.Length == 6 && memcmp(e->Name.Buffer, L"Afd", 6) == 0) found_afd = 1;
                e++;
            }
            CHECK(found_nsi && found_afd, "\\Device enum missing Nsi=%d Afd=%d", found_nsi, found_afd);
        }
    }

    for (int i = 0; i < 4; i++) if (dirs[i].h) pNtClose(dirs[i].h);

    if (fails) {
        fprintf(stderr, "WAVE_941 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_941 OK\n");
    return 0;
}
