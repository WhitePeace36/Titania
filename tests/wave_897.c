/*
 * Wave 897 regression & performance tests:
 *  1. PROCMAP_QUERY O(log V) fast path for GetMappedFileNameW, NtQueryVirtualMemory(cls=2),
 *     and NtAreMappedFilesTheSame (file-backed vs anonymous private mappings).
 *  2. Single-pass + cached NtQueryVirtualMemory(cls=3 MemoryRegionInformation & cls=5
 *     MemorySharedCommitInformation) across a 256-page reservation split into 240+ subregions,
 *     plus cache invalidation on VirtualAlloc commit.
 *  3. O(log N) CertEnumCertificatesInStore & CertFindCertificateInStore over 600 distinct certs,
 *     including delete-during-enumeration.
 *  4. Per-handle snapshot caching in NtQueryDirectoryObject(single_entry=TRUE) walking 350+
 *     named events in \BaseNamedObjects, plus restart_scan=TRUE refresh.
 *  5. Registry-generation-cached MsiEnumComponentsW/ExW & MsiEnumProductsW/ExW over 250
 *     components and 50 products, plus immediate invalidation on registry add/delete.
 */
#include <windows.h>
#include <wincrypt.h>
#include <psapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    UNICODE_STRING_ ObjectName;
    UNICODE_STRING_ ObjectTypeName;
} OBJECT_DIRECTORY_INFORMATION_;
typedef struct {
    PVOID AllocationBase;
    ULONG AllocationProtect;
    ULONG RegionType;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
    ULONG_PTR PartitionId;
    ULONG_PTR NodePreference;
} MEMORY_REGION_INFORMATION_;

typedef NTSTATUS (WINAPI *fn_QVM)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *fn_Same)(PVOID, PVOID);
typedef NTSTATUS (WINAPI *fn_OpenDir)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (WINAPI *fn_QueryDir)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef UINT (WINAPI *fn_MsiEnumCompW)(DWORD, LPWSTR);
typedef UINT (WINAPI *fn_MsiEnumCompExW)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD *, LPWSTR, LPDWORD);
typedef UINT (WINAPI *fn_MsiEnumProdW)(DWORD, LPWSTR);
typedef UINT (WINAPI *fn_MsiEnumProdExW)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPWSTR, DWORD *, LPWSTR, LPDWORD);

static double now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

/* 1. PROCMAP_QUERY fast path for mapped filenames & NtAreMappedFilesTheSame */
static void test_mapped_filename_and_same(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_QVM pQVM = (fn_QVM)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    fn_Same pSame = (fn_Same)(void *)GetProcAddress(nt, "NtAreMappedFilesTheSame");
    CHECK(pQVM && pSame);
    if (!pQVM || !pSame) return;

    WCHAR tmpdir[MAX_PATH] = {0}, f1[MAX_PATH] = {0}, f2[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    swprintf(f1, MAX_PATH, L"%sw897_map1_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    swprintf(f2, MAX_PATH, L"%sw897_map2_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE h1 = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(f2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE);
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) return;

    BYTE page[4096];
    memset(page, 0x5A, sizeof page);
    DWORD wr = 0;
    CHECK(WriteFile(h1, page, sizeof page, &wr, NULL) && wr == sizeof page);
    CHECK(WriteFile(h2, page, sizeof page, &wr, NULL) && wr == sizeof page);

    HANDLE m1 = CreateFileMappingW(h1, NULL, PAGE_READWRITE, 0, sizeof page, NULL);
    HANDLE m2 = CreateFileMappingW(h2, NULL, PAGE_READWRITE, 0, sizeof page, NULL);
    CHECK(m1 && m2);
    void *v1a = MapViewOfFile(m1, FILE_MAP_READ, 0, 0, sizeof page);
    void *v1b = MapViewOfFile(m1, FILE_MAP_READ, 0, 0, sizeof page);
    void *v2  = MapViewOfFile(m2, FILE_MAP_READ, 0, 0, sizeof page);
    void *anon = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(v1a && v1b && v2 && anon);

    /* File-backed view: GetMappedFileNameW + NtQueryVirtualMemory(cls=2) succeed with NT path */
    WCHAR name[512] = {0};
    DWORD nlen = GetMappedFileNameW(GetCurrentProcess(), v1a, name, 512);
    CHECK(nlen > 0);
    CHECK(wcsstr(name, L"\\Device\\") == name);
    CHECK(wcsstr(name, L"w897_map1_") != NULL);

    BYTE qbuf[2048];
    SIZE_T rlen = 0;
    NTSTATUS st = pQVM(GetCurrentProcess(), v1a, 2, qbuf, sizeof qbuf, &rlen);
    CHECK(st == 0);
    UNICODE_STRING_ *us = (UNICODE_STRING_ *)qbuf;
    CHECK(us->Length > 0 && us->Buffer && wcsstr(us->Buffer, L"w897_map1_") != NULL);

    /* Anonymous VirtualAlloc: must fail with STATUS_INVALID_ADDRESS / 0 */
    SetLastError(0);
    CHECK(GetMappedFileNameW(GetCurrentProcess(), anon, name, 512) == 0);
    CHECK(pQVM(GetCurrentProcess(), anon, 2, qbuf, sizeof qbuf, &rlen) == (NTSTATUS)0xC0000141);

    /* NtAreMappedFilesTheSame: MEM_IMAGE (own exe) vs MEM_MAPPED view of same exe exercises mapped_file_of */
    WCHAR exe_path[MAX_PATH] = {0};
    CHECK(GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0);
    HANDLE hexe = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE mexe = hexe != INVALID_HANDLE_VALUE ? CreateFileMappingW(hexe, NULL, PAGE_READONLY, 0, 0, NULL) : NULL;
    void *vexe = mexe ? MapViewOfFile(mexe, FILE_MAP_READ, 0, 0, 4096) : NULL;
    HMODULE self = GetModuleHandleW(NULL);
    CHECK(vexe != NULL && self != NULL);

    CHECK(pSame(self, vexe) == 0);
    CHECK(pSame(self, v2) == (NTSTATUS)0xC00000D4);
    CHECK(pSame(v1a, v1a) == 0);
    CHECK(pSame(v1a, anon) == (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */);

    /* Speed check: 500 iterations must not parse /proc/self/maps */
    double t0 = now_ms();
    for (int i = 0; i < 500; i++) {
        CHECK(GetMappedFileNameW(GetCurrentProcess(), v1a, name, 512) > 0);
        CHECK(pSame(self, vexe) == 0);
    }
    double dt = now_ms() - t0;
    printf("w897_mapped: 500x GetMappedFileNameW+Same in %.1f ms\n", dt);
    CHECK(dt < 3000.0);

    if (vexe) UnmapViewOfFile(vexe);
    if (mexe) CloseHandle(mexe);
    if (hexe != INVALID_HANDLE_VALUE) CloseHandle(hexe);
    VirtualFree(anon, 0, MEM_RELEASE);
    UnmapViewOfFile(v1a); UnmapViewOfFile(v1b); UnmapViewOfFile(v2);
    CloseHandle(m1); CloseHandle(m2);
    CloseHandle(h1); CloseHandle(h2);
    DeleteFileW(f1); DeleteFileW(f2);
}

/* 2. NtQueryVirtualMemory(cls=3 & cls=5) across 240+ split subregions */
static void test_vm_region_info(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_QVM pQVM = (fn_QVM)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    CHECK(pQVM != NULL);
    if (!pQVM) return;

    const SIZE_T total_pages = 256;
    const SIZE_T commit_pages = 240;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total_pages * 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base != NULL);
    if (!base) return;

    /* Commit 240 pages with alternating protections -> 241 distinct AVL subregions */
    for (SIZE_T i = 0; i < commit_pages; i++) {
        DWORD prot = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
        CHECK(VirtualAlloc(base + i * 4096, 4096, MEM_COMMIT, prot) != NULL);
    }

    double t0 = now_ms();
    for (SIZE_T i = 0; i < total_pages; i++) {
        MEMORY_REGION_INFORMATION_ mri;
        memset(&mri, 0, sizeof mri);
        SIZE_T rl = 0;
        NTSTATUS st = pQVM(GetCurrentProcess(), base + i * 4096, 3, &mri, sizeof mri, &rl);
        if (st != 0 || mri.AllocationBase != base ||
            mri.RegionSize != total_pages * 4096 || mri.CommitSize != commit_pages * 4096) {
            printf("FAIL mri page %zu: st=%#lx ab=%p rsz=%zu csz=%zu\n",
                   (size_t)i, (unsigned long)st, mri.AllocationBase,
                   (size_t)mri.RegionSize, (size_t)mri.CommitSize);
            fails++;
            break;
        }
#ifdef _WIN64
        SIZE_T sc_pages = 0;
        st = pQVM(GetCurrentProcess(), base + i * 4096, 5, &sc_pages, sizeof sc_pages, &rl);
        if (st != 0 || sc_pages != commit_pages) {
            printf("FAIL cls=5 page %zu: st=%#lx pages=%zu\n", (size_t)i, (unsigned long)st, (size_t)sc_pages);
            fails++;
            break;
        }
#endif
    }
    double dt = now_ms() - t0;
    printf("w897_vm_region: 256x cls=3(+5) on 241 subregions in %.1f ms\n", dt);
    CHECK(dt < 2000.0);

    /* Cache invalidation: commit one more page and immediately re-query */
    CHECK(VirtualAlloc(base + commit_pages * 4096, 4096, MEM_COMMIT, PAGE_READWRITE) != NULL);
    MEMORY_REGION_INFORMATION_ mri2 = {0};
    SIZE_T rl = 0;
    CHECK(pQVM(GetCurrentProcess(), base + 10 * 4096, 3, &mri2, sizeof mri2, &rl) == 0);
    CHECK(mri2.RegionSize == total_pages * 4096);
    CHECK(mri2.CommitSize == (commit_pages + 1) * 4096);

    VirtualFree(base, 0, MEM_RELEASE);
}

/* 3. O(log N) CertEnumCertificatesInStore & CertFindCertificateInStore */
static void test_cert_enum(void)
{
    /* Minimal valid X.509 v1 DER certificate (129 bytes); bytes [6..9] = 4-byte positive serial */
    static const BYTE tmpl[129] = {
        0x30, 0x7f,                                                                   /* Certificate SEQUENCE (127) */
        0x30, 0x6a,                                                                   /* tbsCertificate SEQUENCE (106) */
        0x02, 0x04, 0x01, 0x00, 0x00, 0x00,                                           /* serialNumber INTEGER */
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, /* sigAlg */
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x54,       /* issuer CN=T */
        0x30, 0x1e,                                                                   /* validity */
        0x17, 0x0d, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0d, '3','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x54,       /* subject CN=T */
        0x30, 0x17, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        0x03, 0x06, 0x00, 0x30, 0x03, 0x02, 0x01, 0x01,                               /* spki */
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, /* signatureAlgorithm */
        0x03, 0x02, 0x00, 0x00                                                        /* signatureValue */
    };

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store != NULL);
    if (!store) return;

    const int N = 600;
    BYTE hash580[20] = {0};
    DWORD hlen = sizeof hash580;
    for (int i = 0; i < N; i++) {
        BYTE der[sizeof tmpl];
        memcpy(der, tmpl, sizeof tmpl);
        der[8] = (BYTE)((i >> 8) & 0xFF);
        der[9] = (BYTE)(i & 0xFF);
        PCCERT_CONTEXT added = NULL;
        BOOL ok = CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, sizeof der,
                                                   CERT_STORE_ADD_NEW, i == 580 ? &added : NULL);
        if (!ok) { printf("FAIL add cert %d gle=%lu\n", i, (unsigned long)GetLastError()); fails++; break; }
        if (i == 580 && added) {
            CHECK(CertGetCertificateContextProperty(added, CERT_SHA1_HASH_PROP_ID, hash580, &hlen) && hlen == 20);
            CertFreeCertificateContext(added);
        }
    }

    double t0 = now_ms();
    int cnt = 0;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        /* Win11 26100: newest first (crypt32 LIFO since Wave 910 3bcb2a69; live oracle in wave_1013_sweep67_68).
         * Verify the strict order via serial bytes [8..9] */
        int want = N - 1 - cnt;
        if (c->cbCertEncoded != sizeof tmpl ||
            c->pbCertEncoded[8] != (BYTE)((want >> 8) & 0xFF) ||
            c->pbCertEncoded[9] != (BYTE)(want & 0xFF)) {
            printf("FAIL cert order at %d\n", cnt);
            fails++;
            CertFreeCertificateContext(c);
            break;
        }
        cnt++;
    }
    CHECK(cnt == N);

    /* CertFindCertificateInStore(CERT_FIND_SHA1_HASH) + CERT_FIND_ANY */
    CRYPT_HASH_BLOB hb = { 20, hash580 };
    PCCERT_CONTEXT f = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
    CHECK(f != NULL && f->cbCertEncoded == sizeof tmpl && f->pbCertEncoded[8] == (580 >> 8) && f->pbCertEncoded[9] == (580 & 0xFF));
    if (f) CertFreeCertificateContext(f);

    int fcnt = 0;
    f = NULL;
    while ((f = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, f)) != NULL) fcnt++;
    CHECK(fcnt == N);

    /* Delete-during-enum: delete every even cert while walking all N in order */
    int seen = 0;
    c = NULL;
    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        int id = ((int)c->pbCertEncoded[8] << 8) | (int)c->pbCertEncoded[9];
        if (id != N - 1 - seen) { printf("FAIL delete-during-enum at %d got %d\n", seen, id); fails++; CertFreeCertificateContext(c); break; }
        if ((id & 1) == 0) {
            PCCERT_CONTEXT dup = CertDuplicateCertificateContext(c);
            CHECK(CertDeleteCertificateFromStore(dup));
        }
        seen++;
    }
    CHECK(seen == N);

    /* Remaining count must be N / 2 (odd certs only, newest first) */
    int rem = 0;
    c = NULL;
    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        int id = ((int)c->pbCertEncoded[8] << 8) | (int)c->pbCertEncoded[9];
        if (id != N - 1 - rem * 2) { printf("FAIL remaining cert %d got %d\n", rem, id); fails++; CertFreeCertificateContext(c); break; }
        rem++;
    }
    CHECK(rem == N / 2);
    double dt = now_ms() - t0;
    printf("w897_cert: 600-cert enum+find+del-enum in %.1f ms\n", dt);
    CHECK(dt < 3000.0);

    CertCloseStore(store, 0);
}

/* 4. NtQueryDirectoryObject(single_entry=TRUE) per-handle snapshot cache */
static void test_nt_query_dir_object(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_OpenDir pOpen = (fn_OpenDir)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    fn_QueryDir pQuery = (fn_QueryDir)(void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    CHECK(pOpen && pQuery);
    if (!pOpen || !pQuery) return;

    const int N = 350;
    HANDLE evs[350];
    memset(evs, 0, sizeof evs);
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < N; i++) {
        WCHAR nm[64];
        swprintf(nm, 64, L"Global\\w897_%lu_ev_%04d", (unsigned long)pid, i);
        evs[i] = CreateEventW(NULL, TRUE, FALSE, nm);
        if (!evs[i]) { printf("FAIL CreateEvent %d gle=%lu\n", i, (unsigned long)GetLastError()); fails++; break; }
    }

    WCHAR dpath[] = L"\\BaseNamedObjects";
    UNICODE_STRING_ dus = { (USHORT)(wcslen(dpath) * 2), (USHORT)((wcslen(dpath) + 1) * 2), dpath };
    OBJECT_ATTRIBUTES_ oa = { sizeof oa, NULL, &dus, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hdir = NULL;
    CHECK(pOpen(&hdir, 0x0001 /* DIRECTORY_QUERY */, &oa) == 0 && hdir);
    if (!hdir) goto cleanup;

    WCHAR prefix[48];
    swprintf(prefix, 48, L"w897_%lu_ev_", (unsigned long)pid);
    size_t plen = wcslen(prefix);

    BYTE seen[350];
    memset(seen, 0, sizeof seen);
    BYTE buf[1024];
    ULONG ctx = 0, rl = 0;
    BOOLEAN first = TRUE;
    int dups = 0, total = 0;

    double t0 = now_ms();
    for (;;) {
        NTSTATUS st = pQuery(hdir, buf, sizeof buf, TRUE, first, &ctx, &rl);
        first = FALSE;
        if (st == (NTSTATUS)0x8000001A /* STATUS_NO_MORE_ENTRIES */) break;
        if (st != 0) { printf("FAIL NtQueryDirectoryObject st=%#lx\n", (unsigned long)st); fails++; break; }
        OBJECT_DIRECTORY_INFORMATION_ *info = (OBJECT_DIRECTORY_INFORMATION_ *)buf;
        total++;
        if (info->ObjectName.Buffer && info->ObjectName.Length >= plen * 2 &&
            wcsncmp(info->ObjectName.Buffer, prefix, plen) == 0) {
            int idx = _wtoi(info->ObjectName.Buffer + plen);
            if (idx >= 0 && idx < N) {
                if (seen[idx]) dups++;
                seen[idx] = 1;
            }
        }
    }
    double dt = now_ms() - t0;
    int found = 0;
    for (int i = 0; i < N; i++) found += seen[i];
    printf("w897_ntdir: single_entry walk %d entries (%d/%d ours, %d dups) in %.1f ms\n", total, found, N, dups, dt);
    CHECK(found == N && dups == 0);
    CHECK(dt < 3000.0);

    /* restart_scan=TRUE must refresh snapshot and pick up a newly created event */
    WCHAR extra_nm[64], extra_leaf[64];
    swprintf(extra_nm, 64, L"Global\\w897_%lu_extra", (unsigned long)pid);
    swprintf(extra_leaf, 64, L"w897_%lu_extra", (unsigned long)pid);
    HANDLE hextra = CreateEventW(NULL, TRUE, FALSE, extra_nm);
    CHECK(hextra != NULL);
    int saw_extra = 0;
    first = TRUE;
    for (;;) {
        NTSTATUS st = pQuery(hdir, buf, sizeof buf, TRUE, first, &ctx, &rl);
        first = FALSE;
        if (st == (NTSTATUS)0x8000001A) break;
        if (st != 0) { fails++; break; }
        OBJECT_DIRECTORY_INFORMATION_ *info = (OBJECT_DIRECTORY_INFORMATION_ *)buf;
        if (info->ObjectName.Buffer && wcscmp(info->ObjectName.Buffer, extra_leaf) == 0) saw_extra = 1;
    }
    CHECK(saw_extra);
    if (hextra) CloseHandle(hextra);
    CloseHandle(hdir);

cleanup:
    for (int i = 0; i < N; i++) if (evs[i]) CloseHandle(evs[i]);
}

/* 5. MsiEnumComponentsW/ExW & MsiEnumProductsW/ExW caching + invalidation */
static void make_squashed_guid(WCHAR out[33], DWORD prefix, int idx)
{
    /* 32 uppercase hex chars: valid squashed MSI GUID */
    swprintf(out, 33, L"%08lX897040008970%012X", (unsigned long)prefix, (unsigned)(idx + 1));
}

static void test_msi_enum(void)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL);
    if (!msi) return;
    fn_MsiEnumCompW   pEnumComp   = (fn_MsiEnumCompW)(void *)GetProcAddress(msi, "MsiEnumComponentsW");
    fn_MsiEnumCompExW pEnumCompEx = (fn_MsiEnumCompExW)(void *)GetProcAddress(msi, "MsiEnumComponentsExW");
    fn_MsiEnumProdW   pEnumProd   = (fn_MsiEnumProdW)(void *)GetProcAddress(msi, "MsiEnumProductsW");
    fn_MsiEnumProdExW pEnumProdEx = (fn_MsiEnumProdExW)(void *)GetProcAddress(msi, "MsiEnumProductsExW");
    CHECK(pEnumComp && pEnumCompEx && pEnumProd && pEnumProdEx);
    if (!pEnumComp || !pEnumCompEx || !pEnumProd || !pEnumProdEx) return;

    const WCHAR *comp_root = L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Components";
    const WCHAR *prod_root = L"Software\\Classes\\Installer\\Products";
    HKEY hcomp = NULL, hprod = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, comp_root, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hcomp, NULL) == ERROR_SUCCESS);
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, prod_root, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hprod, NULL) == ERROR_SUCCESS);
    if (!hcomp || !hprod) return;

    const int NC = 250, NP = 50;
    DWORD tag = (GetCurrentProcessId() & 0xFFFFu) | 0xA8970000u;
    for (int i = 0; i < NC; i++) {
        WCHAR sq[33]; make_squashed_guid(sq, tag, i);
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(hcomp, sq, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS);
        if (hk) RegCloseKey(hk);
    }
    for (int i = 0; i < NP; i++) {
        WCHAR sq[33]; make_squashed_guid(sq, tag ^ 0x11110000u, i);
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(hprod, sq, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS);
        if (hk) RegCloseKey(hk);
    }

    /* Enumerate all components sequentially */
    double t0 = now_ms();
    DWORD c_cnt = 0;
    WCHAR gbuf[40];
    UINT r;
    while ((r = pEnumComp(c_cnt, gbuf)) == ERROR_SUCCESS) c_cnt++;
    CHECK(r == ERROR_NO_MORE_ITEMS && c_cnt >= (DWORD)NC);

    DWORD cex_cnt = 0;
    DWORD octx = 0;
    while ((r = pEnumCompEx(NULL, 4 /* MACHINE */, cex_cnt, gbuf, &octx, NULL, NULL)) == ERROR_SUCCESS) cex_cnt++;
    CHECK(r == ERROR_NO_MORE_ITEMS && cex_cnt >= (DWORD)NC);

    DWORD p_cnt = 0;
    while ((r = pEnumProd(p_cnt, gbuf)) == ERROR_SUCCESS) p_cnt++;
    CHECK(r == ERROR_NO_MORE_ITEMS && p_cnt >= (DWORD)NP);

    DWORD pex_cnt = 0;
    while ((r = pEnumProdEx(NULL, NULL, 4 /* MACHINE */, pex_cnt, gbuf, &octx, NULL, NULL)) == ERROR_SUCCESS) pex_cnt++;
    CHECK(r == ERROR_NO_MORE_ITEMS && pex_cnt >= (DWORD)NP);
    double dt = now_ms() - t0;
    printf("w897_msi: enum %lu/%lu comps + %lu/%lu prods in %.1f ms\n",
           (unsigned long)c_cnt, (unsigned long)cex_cnt, (unsigned long)p_cnt, (unsigned long)pex_cnt, dt);
    CHECK(dt < 3000.0);

    /* Registry write invalidation: add 1 component + 1 product -> counts immediately grow by +1 */
    WCHAR sq_c_extra[33], sq_p_extra[33];
    make_squashed_guid(sq_c_extra, tag, NC);
    make_squashed_guid(sq_p_extra, tag ^ 0x11110000u, NP);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(hcomp, sq_c_extra, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS);
    if (hk) RegCloseKey(hk);
    CHECK(RegCreateKeyExW(hprod, sq_p_extra, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS);
    if (hk) RegCloseKey(hk);

    DWORD c_cnt2 = 0, p_cnt2 = 0;
    while (pEnumComp(c_cnt2, gbuf) == ERROR_SUCCESS) c_cnt2++;
    while (pEnumProd(p_cnt2, gbuf) == ERROR_SUCCESS) p_cnt2++;
    CHECK(c_cnt2 == c_cnt + 1);
    CHECK(p_cnt2 == p_cnt + 1);

    /* Cleanup + delete invalidation check */
    for (int i = 0; i <= NC; i++) {
        WCHAR sq[33]; make_squashed_guid(sq, tag, i);
        RegDeleteKeyW(hcomp, sq);
    }
    for (int i = 0; i <= NP; i++) {
        WCHAR sq[33]; make_squashed_guid(sq, tag ^ 0x11110000u, i);
        RegDeleteKeyW(hprod, sq);
    }
    DWORD c_cnt3 = 0, p_cnt3 = 0;
    while (pEnumComp(c_cnt3, gbuf) == ERROR_SUCCESS) c_cnt3++;
    while (pEnumProd(p_cnt3, gbuf) == ERROR_SUCCESS) p_cnt3++;
    CHECK(c_cnt3 == c_cnt - (DWORD)NC);
    CHECK(p_cnt3 == p_cnt - (DWORD)NP);

    RegCloseKey(hcomp);
    RegCloseKey(hprod);
}

int main(void)
{
    test_mapped_filename_and_same();
    test_vm_region_info();
    test_cert_enum();
    test_nt_query_dir_object();
    test_msi_enum();
    if (fails) { printf("WAVE_897 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_897 OK\n");
    return 0;
}
