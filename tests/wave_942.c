/*
 * Wave 942: Win11 10.0.26100 Sweep Pack 5 Stateful NT Parity + RtlLookupFunctionEntry.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA;
typedef struct { union { NTSTATUS Status; PVOID Pointer; } u; ULONG_PTR Information; } IOSB;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID;
typedef struct { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; PVOID ValuePtr; } u; PSIZE_T ReturnLength; } PS_ATTR;
typedef struct { SIZE_T TotalLength; PS_ATTR Attributes[1]; } PS_ATTR_LIST_1;

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void init_us(US *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}
static void init_oa(OA *oa, HANDLE root, US *name, ULONG attrs)
{
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

static DWORD WINAPI noop_thr(PVOID arg) { (void)arg; return 0; }
#if defined(_M_X64) || defined(__x86_64__)
static volatile DWORD g_data_probe = 0x12345678u;
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(nt != NULL && adv != NULL, "load ntdll/advapi32");
    if (!nt || !adv) return 1;

    typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
    typedef NTSTATUS (NTAPI *fn_NtCreateFile)(PHANDLE, ACCESS_MASK, OA *, IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtOpenFile)(PHANDLE, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, OA *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, OA *, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtCreateKey)(PHANDLE, ACCESS_MASK, OA *, ULONG, US *, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtOpenKey)(PHANDLE, ACCESS_MASK, OA *);
    typedef NTSTATUS (NTAPI *fn_NtOpenKeyEx)(PHANDLE, ACCESS_MASK, OA *, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtDeleteKey)(HANDLE);
    typedef LONG (WINAPI *fn_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
    typedef LONG (WINAPI *fn_RegCloseKey)(HKEY);

    fn_NtClose              pClose  = (fn_NtClose)(void *)GetProcAddress(nt, "NtClose");
    fn_NtCreateFile         pCF     = (fn_NtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    fn_NtOpenFile           pOF     = (fn_NtOpenFile)(void *)GetProcAddress(nt, "NtOpenFile");
    fn_NtCreateSection      pCS     = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection   pMV     = (fn_NtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUV     = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    fn_NtReadVirtualMemory  pRVM    = (fn_NtReadVirtualMemory)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    fn_NtWriteVirtualMemory pWVM    = (fn_NtWriteVirtualMemory)(void *)GetProcAddress(nt, "NtWriteVirtualMemory");
    fn_NtCreateThreadEx     pCTE    = (fn_NtCreateThreadEx)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    fn_NtCreateKey          pCK     = (fn_NtCreateKey)(void *)GetProcAddress(nt, "NtCreateKey");
    fn_NtOpenKey            pOK     = (fn_NtOpenKey)(void *)GetProcAddress(nt, "NtOpenKey");
    fn_NtOpenKeyEx          pOKE    = (fn_NtOpenKeyEx)(void *)GetProcAddress(nt, "NtOpenKeyEx");
    fn_NtDeleteKey          pDK     = (fn_NtDeleteKey)(void *)GetProcAddress(nt, "NtDeleteKey");
    fn_RegOpenKeyExW        pROK    = (fn_RegOpenKeyExW)(void *)GetProcAddress(adv, "RegOpenKeyExW");
    fn_RegCloseKey          pRCK    = (fn_RegCloseKey)(void *)GetProcAddress(adv, "RegCloseKey");

    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);

    /* 1. RtlLookupFunctionEntry (x64): leave *ImageBase unchanged on non-module miss, set on module data/code. */
#if defined(_M_X64) || defined(__x86_64__)
    {
        typedef PVOID (NTAPI *fn_LFE)(ULONG64, PULONG64, PVOID);
        fn_LFE pLFE = (fn_LFE)(void *)GetProcAddress(nt, "RtlLookupFunctionEntry");
        CHECK(pLFE != NULL, "RtlLookupFunctionEntry");
        if (pLFE) {
            volatile DWORD stack_v = 1;
            ULONG64 self_base = (ULONG64)(uintptr_t)GetModuleHandleW(NULL);
            ULONG64 sent = 0xDEADBEEFCAFEBABEULL;
            ULONG64 ib = sent;
            CHECK(pLFE(0ULL, &ib, NULL) == NULL && ib == sent, "LFE zero ib=%llx", (unsigned long long)ib);
            ib = sent;
            CHECK(pLFE(0x1000ULL, &ib, NULL) == NULL && ib == sent, "LFE 0x1000 ib=%llx", (unsigned long long)ib);
            ib = sent;
            CHECK(pLFE((ULONG64)(uintptr_t)&stack_v, &ib, NULL) == NULL && ib == sent, "LFE stack ib=%llx", (unsigned long long)ib);
            ib = sent;
            CHECK(pLFE((ULONG64)(uintptr_t)&g_data_probe, &ib, NULL) == NULL && ib == self_base, "LFE data_global ib=%llx", (unsigned long long)ib);
            ib = sent;
            CHECK(pLFE((ULONG64)(uintptr_t)&noop_thr, &ib, NULL) != NULL && ib == self_base, "LFE own_fn ib=%llx", (unsigned long long)ib);
        }
    }
#endif

    /* 2. NtReadVirtualMemory / NtWriteVirtualMemory */
    {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc 8k");
        if (pg) {
            DWORD oldp = 0;
            BYTE io[4096];
            memset(io, 0x55, sizeof(io));
            memset(pg, 0x33, 8192);
            VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);

            SIZE_T nb = 0xDEADBEEFu;
            CHECK(pRVM(h_bad, pg, io, 0, &nb) == 0 && nb == 0, "RVM bad len0 nb=%lu", (unsigned long)nb);
            nb = 0xDEADBEEFu;
            CHECK(pRVM(h_bad, pg, io, 16, &nb) == (NTSTATUS)0xC0000008 && nb == 0, "RVM bad len16 nb=%lu", (unsigned long)nb);
            nb = 0xDEADBEEFu;
            CHECK(pWVM(h_bad, pg, io, 0, &nb) == 0 && nb == 0, "WVM bad len0 nb=%lu", (unsigned long)nb);
            nb = 0xDEADBEEFu;
            CHECK(pWVM(h_bad, pg, io, 16, &nb) == (NTSTATUS)0xC0000008 && nb == 0, "WVM bad len16 nb=%lu", (unsigned long)nb);

            nb = 0xDEADBEEFu;
            CHECK(pRVM(GetCurrentProcess(), pg, unmapped, 16, &nb) == (NTSTATUS)0x8000000D && nb == 0,
                  "RVM unmapped_dst nb=%lu", (unsigned long)nb);

            /* Cross-page RW -> NOACCESS: len=16 writes 8 bytes, len=4096 reports 8 without mutating page 0. */
            memset(pg, 0x33, 4096);
            nb = 0xDEADBEEFu;
            CHECK(pWVM(GetCurrentProcess(), pg + 4088, io, 16, &nb) == (NTSTATUS)0x8000000D && nb == 8 && pg[4088] == 0x55,
                  "WVM x_rw_na len16 nb=%lu b=%02x", (unsigned long)nb, pg[4088]);

            memset(pg, 0x33, 4096);
            nb = 0xDEADBEEFu;
            CHECK(pWVM(GetCurrentProcess(), pg + 4088, io, 4096, &nb) == (NTSTATUS)0x8000000D && nb == 8 && pg[4088] == 0x33,
                  "WVM x_rw_na len4096 nb=%lu b=%02x", (unsigned long)nb, pg[4088]);

            VirtualProtect(pg + 4096, 4096, PAGE_READONLY, &oldp);
            memset(pg, 0x33, 4096);
            nb = 0xDEADBEEFu;
            CHECK(pWVM(GetCurrentProcess(), pg + 4088, io, 4096, &nb) == (NTSTATUS)0x8000000D && nb == 8 && pg[4088] == 0x33,
                  "WVM x_rw_ro len4096 nb=%lu b=%02x", (unsigned long)nb, pg[4088]);

            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* 3. NtCreateSection / NtMapViewOfSection */
    {
        HANDLE hs = NULL;
        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 65536;
        CHECK(pCS(&hs, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_IMAGE, NULL) == (NTSTATUS)0xC0000020 && !hs,
              "CreateSection pf SEC_IMAGE -> STATUS_INVALID_FILE_FOR_SECTION");
        maxsz.QuadPart = -1;
        CHECK(pCS(&hs, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL) == (NTSTATUS)0xC0000040 && !hs,
              "CreateSection neg maxsz -> STATUS_SECTION_TOO_BIG");

        maxsz.QuadPart = 65536;
        CHECK(pCS(&hs, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && hs, "CreateSection pf_rw");
        if (hs) {
            void *b = NULL; SIZE_T vs = 4096;
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 0, PAGE_NOACCESS) == 0 && b, "MapView PAGE_NOACCESS");
            if (b) pUV(GetCurrentProcess(), b);

            b = NULL; vs = 4096;
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 0, PAGE_READWRITE | PAGE_GUARD) == 0 && b, "MapView PAGE_GUARD");
            if (b) pUV(GetCurrentProcess(), b);

            b = NULL; vs = 4096;
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 0, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D, "MapView inherit 0");
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 3, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D, "MapView inherit 3");
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 16384, NULL, &vs, 2, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D, "MapView commit>vs");
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC000000D, "MapView MEM_RESERVE on SEC_COMMIT");

            b = NULL; vs = 4096;
            CHECK(pMV(hs, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 1u, PAGE_READWRITE) == 0 && b, "MapView NUMA alloc=1");
            if (b) pUV(GetCurrentProcess(), b);
            pClose(hs);
        }

        /* Handle access check precedes section protection mismatch (SECTION_MAP_READ -> STATUS_ACCESS_DENIED). */
        HANDLE hro = NULL;
        CHECK(pCS(&hro, SECTION_MAP_READ, NULL, &maxsz, PAGE_READONLY, SEC_COMMIT, NULL) == 0 && hro, "CreateSection ro");
        if (hro) {
            void *b = NULL; SIZE_T vs = 4096;
            CHECK(pMV(hro, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 0, PAGE_READWRITE) == (NTSTATUS)0xC0000022, "MapView ro->RW ACCESS_DENIED");
            CHECK(pMV(hro, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 0, PAGE_EXECUTE_READ) == (NTSTATUS)0xC0000022, "MapView ro->RX ACCESS_DENIED");
            CHECK(pMV(hro, GetCurrentProcess(), &b, 0, 0, NULL, &vs, 2, 0, PAGE_READWRITE | PAGE_GUARD) == (NTSTATUS)0xC0000022, "MapView ro->GUARD ACCESS_DENIED");
            pClose(hro);
        }
    }

    /* 4. NtCreateFile / NtOpenFile & Win32 CreateFileW / GetFileAttributes(Ex)W */
    {
        WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], ntdir[MAX_PATH + 16], ntf[MAX_PATH + 16];
        GetTempPathW(MAX_PATH, tmp);
        size_t tl = wcslen(tmp);
        if (tl && tmp[tl - 1] == L'\\') tmp[tl - 1] = 0;
        swprintf(dir, MAX_PATH, L"%ls\\tt_w942_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        swprintf(fpath, MAX_PATH, L"%ls\\f.dat", dir);
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        swprintf(ntdir, MAX_PATH + 16, L"\\??\\%ls", dir);
        swprintf(ntf, MAX_PATH + 16, L"\\??\\%ls", fpath);

        US us; OA oa; IOSB io; HANDLE h = NULL;
        init_us(&us, ntdir); init_oa(&oa, NULL, &us, 0x40);
        CHECK(pCF(&h, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, 0 /* SUPERSEDE */, 0, NULL, 0) == (NTSTATUS)0xC0000035, "NtCF exist_dir SUPERSEDE");
        CHECK(pCF(&h, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, 4 /* OVERWRITE */, 0, NULL, 0) == (NTSTATUS)0xC0000035, "NtCF exist_dir OVERWRITE");
        CHECK(pCF(&h, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, 0, 1 /* DIR */, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF exist_dir_opt SUPERSEDE");

        init_us(&us, ntf); init_oa(&oa, NULL, &us, 0x40);
        CHECK(pCF(&h, FILE_GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, 1, 0x41 /* DIR|NONDIR */, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF dir_nondir");
        CHECK(pCF(&h, FILE_GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, 1, 0x30 /* SYNC_BOTH */, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF sync_both");
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 7, 1, 0x20 /* SYNC_NONALERT */, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF sync_no_acc");
        CHECK(pCF(&h, FILE_GENERIC_READ, &oa, &io, NULL, 0x80, 7, 1, 0x1000 /* DEL_ON_CLOSE */, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF del_no_acc");
        CHECK(pCF(&h, FILE_GENERIC_READ, &oa, &io, NULL, 0x80, 7, 1, 0x80000000u, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF invalid_hi");
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 8u, 1, 0, NULL, 0) == (NTSTATUS)0xC000000D, "NtCF bad_share");
        CHECK(pCF(&h, 0u, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC0000022, "NtCF acc_zero");
        CHECK(pCF(&h, 0xFFFFFFFFu, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC0000061, "NtCF acc_allbits");

        WCHAR p_null[] = L"\\Device\\Null", p_empty[] = L"", p_baddrv[] = L"\\??\\NonExistentDrive9:\\foo",
              p_baddev[] = L"\\Device\\TitaniaNoSuchDevice", p_emb[] = L"\\??\\C:\\badXnull";
        init_us(&us, p_null); init_oa(&oa, NULL, &us, 0x40); io.Information = 99;
        CHECK(pOF(&h, FILE_GENERIC_READ, &oa, &io, 7, 0) == 0 && h && io.Information == 0, "NtOF \\Device\\Null");
        if (h) { pClose(h); h = NULL; }
        init_us(&us, p_empty); init_oa(&oa, NULL, &us, 0x40);
        CHECK(pOF(&h, FILE_READ_DATA, &oa, &io, 7, 0) == (NTSTATUS)0xC000003B, "NtOF empty");
        init_oa(&oa, NULL, NULL, 0x40);
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC000003B, "NtCF oa_null_name");
        init_us(&us, p_baddrv); init_oa(&oa, NULL, &us, 0x40);
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC000003A, "NtCF bad_drive");
        init_us(&us, p_baddev); init_oa(&oa, NULL, &us, 0x40);
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC0000034, "NtCF bad_device");
        init_us(&us, p_emb); p_emb[10] = 0; init_oa(&oa, NULL, &us, 0x40);
        CHECK(pCF(&h, FILE_READ_DATA, &oa, &io, NULL, 0x80, 7, 1, 0, NULL, 0) == (NTSTATUS)0xC0000033, "NtCF embedded_nul");

        /* Win32 CreateFileW / GetFileAttributes(Ex)W */
        SetLastError(0);
        CHECK(CreateFileW(dir, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, "CFW exist_dir CREATE_ALWAYS");
        SetLastError(0);
        CHECK(CreateFileW(dir, GENERIC_READ | GENERIC_WRITE, 7, NULL, TRUNCATE_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CFW exist_dir TRUNCATE_EXISTING");
        SetLastError(0);
        CHECK(CreateFileW(fpath, GENERIC_READ, 8u, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CFW bad_share");

        SetLastError(0);
        CHECK(GetFileAttributesW(L"\\\\.\\NUL") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_PARAMETER, "GFAW \\\\.\\NUL");
        WIN32_FILE_ATTRIBUTE_DATA fad;
        SetLastError(0);
        CHECK(!GetFileAttributesExW(L"NUL", GetFileExInfoStandard, &fad) && GetLastError() == ERROR_INVALID_PARAMETER, "GFAEW NUL");
        SetLastError(0);
        CHECK(!GetFileAttributesExW(L"\\\\.\\NUL", GetFileExInfoStandard, &fad) && GetLastError() == ERROR_INVALID_PARAMETER, "GFAEW \\\\.\\NUL");
        SetLastError(0);
        CHECK(!GetFileAttributesExW(L"C:\\bad<|>path", GetFileExInfoStandard, &fad) && GetLastError() == ERROR_INVALID_NAME, "GFAEW badchars");
        WCHAR missing[MAX_PATH];
        swprintf(missing, MAX_PATH, L"%ls\\nope.dat", dir);
        SetLastError(0);
        CHECK(!GetFileAttributesExW(missing, GetFileExInfoStandard, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND, "GFAEW null_info missing");

        DeleteFileW(fpath);
        RemoveDirectoryW(dir);
    }

    /* 5. NtCreateThreadEx */
    {
        HANDLE ht = NULL;
        PS_ATTR_LIST_1 al;
        CID cid;
        memset(&al, 0, sizeof(al));
        al.TotalLength = sizeof(SIZE_T);
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE hdr_only");
        al.TotalLength = sizeof(SIZE_T) + 8;
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE short_entry");
        al.TotalLength = sizeof(al) + 3;
        al.Attributes[0].Attribute = 0x10003u;
        al.Attributes[0].Size = sizeof(cid);
        al.Attributes[0].u.ValuePtr = &cid;
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE misaligned");
        al.TotalLength = sizeof(al);
        al.Attributes[0].Attribute = 0xFFFFu;
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE bad_id");
        al.Attributes[0].Attribute = 0xFFFFFFFFu;
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE bad_id_hi");
        CHECK(pCTE(&ht, 0u, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, NULL) == (NTSTATUS)0xC0000022, "CTE zero_access");
#if defined(_M_X64) || defined(__x86_64__)
        al.Attributes[0].Attribute = 0x10003u;
        al.Attributes[0].Size = 4;
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)(uintptr_t)noop_thr, NULL, 1, 0, 0, 0, &al) == (NTSTATUS)0xC000000D, "CTE cid_bad_size x64");
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, h_bad, (PVOID)(uintptr_t)noop_thr, NULL, 0x80u, 0, 0, 0, NULL) == (NTSTATUS)0xC00000F5, "CTE bad_proc 0x80 x64");
#else
        CHECK(pCTE(&ht, THREAD_ALL_ACCESS, NULL, h_bad, (PVOID)(uintptr_t)noop_thr, NULL, 0x80u, 0, 0, 0, NULL) == (NTSTATUS)0xC0000008, "CTE bad_proc 0x80 x86");
#endif
    }

    /* 6. NtCreateKey / NtOpenKey / NtOpenKeyEx */
    {
        HKEY hsw = NULL;
        CHECK(pROK(HKEY_CURRENT_USER, L"Software", 0, KEY_READ | KEY_CREATE_SUB_KEY, &hsw) == 0 && hsw, "open HKCU\\Software");
        if (hsw) {
            WCHAR kname[] = L"TitaniaWave942Tmp", mname[] = L"TitaniaWave942Missing";
            US uk, um; OA oa; ULONG disp = 0; HANDLE hk = NULL, h2 = NULL;
            init_us(&uk, kname); init_us(&um, mname);
            init_oa(&oa, hsw, &uk, 0x40);
            CHECK(pCK(&hk, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp) == 0 && hk, "NtCK create tmp");
            CHECK(pCK(&h2, 0u, &oa, 0, NULL, 0, &disp) == (NTSTATUS)0xC0000022, "NtCK acc_zero");
            CHECK(pCK(&h2, KEY_ALL_ACCESS, &oa, 0, NULL, 4u /* BACKUP_RESTORE */, &disp) == (NTSTATUS)0xC0000022, "NtCK exist backup");
            CHECK(pOKE(&h2, KEY_READ, &oa, 1u /* VOLATILE */) == (NTSTATUS)0xC00000F2, "NtOKE exist volatile");
            CHECK(pOKE(&h2, KEY_READ, &oa, 0xFFFFFFFFu) == (NTSTATUS)0xC00000F2, "NtOKE exist allbits");
            CHECK(pOKE(&h2, KEY_READ, &oa, 4u /* BACKUP_RESTORE */) == (NTSTATUS)0xC0000022, "NtOKE exist backup");
#if defined(_M_X64) || defined(__x86_64__)
            CHECK(pCK(&h2, 0xFFFFFFFFu, &oa, 0, NULL, 0, &disp) == (NTSTATUS)0xC0000022, "NtCK allbits x64");
            CHECK(pOK(&h2, 0xFFFFFFFFu, &oa) == (NTSTATUS)0xC0000022, "NtOK allbits x64");
            CHECK(pOKE(&h2, 0xFFFFFFFFu, &oa, 0) == (NTSTATUS)0xC0000022, "NtOKE allbits x64");
#else
            CHECK(pCK(&h2, 0xFFFFFFFFu, &oa, 0, NULL, 0, &disp) == (NTSTATUS)0xC000000D, "NtCK allbits x86");
            CHECK(pOK(&h2, 0xFFFFFFFFu, &oa) == (NTSTATUS)0xC000000D, "NtOK allbits x86");
            CHECK(pOKE(&h2, 0xFFFFFFFFu, &oa, 0) == (NTSTATUS)0xC000000D, "NtOKE allbits x86");
#endif
            init_oa(&oa, hsw, &um, 0x40);
            CHECK(pOKE(&h2, KEY_READ, &oa, 1u) == (NTSTATUS)0xC00000F2, "NtOKE missing volatile");
            CHECK(pOKE(&h2, KEY_READ, &oa, 4u) == (NTSTATUS)0xC0000034, "NtOKE missing backup");
            if (hk) { pDK(hk); pClose(hk); }
            pRCK(hsw);
        }
    }

    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    if (g_fail) {
        printf("WAVE_942 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_942 OK\n");
    return 0;
}
