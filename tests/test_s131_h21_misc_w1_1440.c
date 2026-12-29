/*
 * Regression test for Sweep 131 W1 (S131-OPEN-2/3/4/7), Hunt 21 final P0 (H21-S6-13),
 * Hunt 21 Slice 1 P1/P2 (Secs 12, 14, 15, 16, 20, 35, 36, 37), and Push 165 MSI Group S1.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <msi.h>
#include <msiquery.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile DWORD g_exc = 0;

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (g_armed) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        g_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void make_temp_dir(WCHAR *out, size_t cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(out, cap, L"%s%ls_%lu", tmp, tag, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

/* 1. S131-OPEN-3 + H21-S6-13: DeviceIoControl unknown FSCTL on regular file -> ERROR_INVALID_FUNCTION (1),
 *    pipe keeps ERROR_NOT_SUPPORTED (50), and sparse-file in_prefix_drive path works on a tight stack. */
typedef struct {
    WCHAR path[MAX_PATH];
    BOOL ok;
} SPARSE_ARG;

static DWORD WINAPI sparse_tight_stack_thread(LPVOID p)
{
    SPARSE_ARG *a = (SPARSE_ARG *)p;
    HANDLE h = CreateFileW(a->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { a->ok = FALSE; return 1; }
    DWORD br = 0;
    BOOL sp = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
    BYTE buf[128];
    memset(buf, 0xAB, sizeof buf);
    DWORD wr = 0;
    WriteFile(h, buf, sizeof buf, &wr, NULL);
    FILE_ALLOCATED_RANGE_BUFFER q = { {0}, {4096} };
    FILE_ALLOCATED_RANGE_BUFFER out[4];
    BOOL qar = DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof q, out, sizeof out, &br, NULL);
    CloseHandle(h);
    a->ok = sp && qar && br >= sizeof(FILE_ALLOCATED_RANGE_BUFFER);
    return 0;
}

static void test_misc_deviceioctl_and_sparse(const WCHAR *dir)
{
    WCHAR fp[MAX_PATH];
    swprintf(fp, MAX_PATH, L"%ls\\devio.bin", dir);
    HANDLE h = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create devio.bin");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD br = 0x1234;
        SetLastError(0);
        BOOL ok = DeviceIoControl(h, 0x0009FFFFu /* unknown FILE_DEVICE_FILE_SYSTEM */, NULL, 0, NULL, 0, &br, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_FUNCTION,
              "S131-OPEN-3: unknown FSCTL on regular file expected 1, got ok=%d gle=%lu", ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = DeviceIoControl(h, 0x000BFFFFu /* non-FS device */, NULL, 0, NULL, 0, &br, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "non-FS ioctl on regular file expected 87, got ok=%d gle=%lu", ok, (unsigned long)GetLastError());
        CloseHandle(h);
    }

    /* Pipe with unknown FILE_DEVICE_FILE_SYSTEM FSCTL (FILE_ANY_ACCESS) must keep ERROR_NOT_SUPPORTED (50). */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 4096), "CreatePipe for ioctl check");
    if (pr && pw) {
        DWORD br = 0;
        SetLastError(0);
        BOOL ok = DeviceIoControl(pr, 0x00093FFFu /* FILE_DEVICE_FILE_SYSTEM, FILE_ANY_ACCESS */, NULL, 0, NULL, 0, &br, NULL);
        CHECK(!ok && GetLastError() == ERROR_NOT_SUPPORTED,
              "pipe unknown FSCTL must keep ERROR_NOT_SUPPORTED(50), got ok=%d gle=%lu", ok, (unsigned long)GetLastError());
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* H21-S6-13: exercise in_prefix_drive on a 64 KiB thread stack. */
    SPARSE_ARG sa;
    memset(&sa, 0, sizeof sa);
    swprintf(sa.path, MAX_PATH, L"%ls\\sparse.bin", dir);
    HANDLE th = CreateThread(NULL, 65536, sparse_tight_stack_thread, &sa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread 64KiB stack");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(sa.ok, "H21-S6-13: FSCTL_SET_SPARSE + QUERY_ALLOCATED_RANGES on tight stack");
    }
    DeleteFileW(fp);
    DeleteFileW(sa.path);
}

/* 2. S131-OPEN-2 + H21-S1-42: CreateSymbolicLinkW unknown flags (0x8000) & PssWalkMarker probing */
typedef struct {
    void *ctx;
    void *(WINAPI *alloc)(void *ctx, DWORD size);
    void (WINAPI *free)(void *ctx, void *p);
} PSS_ALLOC_;

static void *g_pss_ret_ptr = NULL;
static void *g_pss_reprot_page = NULL;
static int g_pss_free_hits = 0;
static void *WINAPI pss_bad_alloc(void *ctx, DWORD sz) { (void)ctx; (void)sz; return g_pss_ret_ptr; }
static void *WINAPI pss_reprot_alloc(void *ctx, DWORD sz)
{
    (void)ctx;
    if (g_pss_reprot_page) {
        DWORD oldp = 0;
        VirtualProtect(g_pss_reprot_page, 4096, PAGE_READONLY, &oldp);
    }
    return HeapAlloc(GetProcessHeap(), 0, sz);
}
static void WINAPI pss_count_free(void *ctx, void *p)
{
    (void)ctx;
    g_pss_free_hits++;
    HeapFree(GetProcessHeap(), 0, p);
}
static void WINAPI pss_noop_free(void *ctx, void *p) { (void)ctx; (void)p; }

static void test_k32ext_symlink_and_pss(const WCHAR *dir)
{
    WCHAR tgt[MAX_PATH], lnk[MAX_PATH];
    swprintf(tgt, MAX_PATH, L"%ls\\sym_tgt.txt", dir);
    swprintf(lnk, MAX_PATH, L"%ls\\sym_lnk.txt", dir);
    HANDLE h = CreateFileW(tgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "hi", 2, &wr, NULL); CloseHandle(h); }

    SetLastError(0x1111);
    BOOLEAN ok = CreateSymbolicLinkW(lnk, tgt, 0x8000u);
    DWORD gle = GetLastError();
    CHECK(ok != 0 && gle == 0, "S131-OPEN-2: CreateSymbolicLinkW(0x8000) expected 1/0, got %u/%lu",
          (unsigned)ok, (unsigned long)gle);
    DeleteFileW(lnk);
    DeleteFileW(tgt);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    DWORD (WINAPI *pCreate)(const PSS_ALLOC_ *, void **) =
        (DWORD (WINAPI *)(const PSS_ALLOC_ *, void **))GetProcAddress(k32, "PssWalkMarkerCreate");
    DWORD (WINAPI *pGet)(void *, ULONG_PTR *) =
        (DWORD (WINAPI *)(void *, ULONG_PTR *))GetProcAddress(k32, "PssWalkMarkerGetPosition");
    DWORD (WINAPI *pSet)(void *, ULONG_PTR) =
        (DWORD (WINAPI *)(void *, ULONG_PTR))GetProcAddress(k32, "PssWalkMarkerSetPosition");
    DWORD (WINAPI *pSeek)(void *) =
        (DWORD (WINAPI *)(void *))GetProcAddress(k32, "PssWalkMarkerSeekToBeginning");
    DWORD (WINAPI *pFree)(void *) =
        (DWORD (WINAPI *)(void *))GetProcAddress(k32, "PssWalkMarkerFree");
    CHECK(pCreate && pGet && pSet && pSeek && pFree, "resolve PssWalkMarker*");
    if (!pCreate || !pGet || !pSet || !pSeek || !pFree) return;

    void *bad = (void *)(ULONG_PTR)0x40;
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");

    /* Custom allocator returning unmapped pointer must fail cleanly without faulting. */
    PSS_ALLOC_ al = { NULL, pss_bad_alloc, pss_noop_free };
    void *mk = (void *)(ULONG_PTR)0x1234;
    g_pss_ret_ptr = bad;
    g_exc = 0;
    DWORD r = 0;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        r = pCreate(&al, &mk);
        g_armed = 0;
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS,
              "H21-S1-42: PssWalkMarkerCreate bad alloc ret expected 87/998, got %lu", (unsigned long)r);
    } else {
        CHECK(0, "H21-S1-42: PssWalkMarkerCreate bad alloc ret faulted exc=0x%lx", (unsigned long)g_exc);
    }

    if (ro) {
        g_pss_ret_ptr = ro;
        g_exc = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            r = pCreate(&al, &mk);
            g_armed = 0;
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS,
                  "H21-S1-42: PssWalkMarkerCreate RO alloc ret expected 87/998, got %lu", (unsigned long)r);
        } else {
            CHECK(0, "H21-S1-42: PssWalkMarkerCreate RO alloc ret faulted exc=0x%lx", (unsigned long)g_exc);
        }
    }

    /* GetPosition / SetPosition / SeekToBeginning with unmapped or RO pointers. */
    ULONG_PTR pos = 0;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        r = pGet(bad, &pos);
        g_armed = 0;
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS, "PssWalkMarkerGetPosition bad m=%lu", (unsigned long)r);
    } else {
        CHECK(0, "H21-S1-42: PssWalkMarkerGetPosition bad m faulted exc=0x%lx", (unsigned long)g_exc);
    }

    void *good_mk = NULL;
    CHECK(pCreate(NULL, &good_mk) == ERROR_SUCCESS && good_mk != NULL, "PssWalkMarkerCreate normal");
    if (good_mk) {
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            r = pGet(good_mk, (ULONG_PTR *)bad);
            g_armed = 0;
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS, "PssWalkMarkerGetPosition bad pos=%lu", (unsigned long)r);
        } else {
            CHECK(0, "H21-S1-42: PssWalkMarkerGetPosition bad pos faulted exc=0x%lx", (unsigned long)g_exc);
        }
        if (ro) {
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                r = pGet(good_mk, (ULONG_PTR *)ro);
                g_armed = 0;
                CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS, "PssWalkMarkerGetPosition RO pos=%lu", (unsigned long)r);
            } else {
                CHECK(0, "H21-S1-42: PssWalkMarkerGetPosition RO pos faulted exc=0x%lx", (unsigned long)g_exc);
            }
        }
        CHECK(pSet(good_mk, 7) == ERROR_SUCCESS, "PssWalkMarkerSetPosition valid");
        CHECK(pGet(good_mk, &pos) == ERROR_SUCCESS && pos == 7, "PssWalkMarkerGetPosition valid");
        CHECK(pSeek(good_mk) == ERROR_SUCCESS, "PssWalkMarkerSeekToBeginning valid");
        CHECK(pGet(good_mk, &pos) == ERROR_SUCCESS && pos == 0, "PssWalkMarkerGetPosition after seek");
        pFree(good_mk);
    }

    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        r = pSet(bad, 5);
        g_armed = 0;
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS, "PssWalkMarkerSetPosition bad m=%lu", (unsigned long)r);
    } else {
        CHECK(0, "H21-S1-42: PssWalkMarkerSetPosition bad m faulted exc=0x%lx", (unsigned long)g_exc);
    }
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        r = pSeek(bad);
        g_armed = 0;
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOACCESS, "PssWalkMarkerSeekToBeginning bad m=%lu", (unsigned long)r);
    } else {
        CHECK(0, "H21-S1-42: PssWalkMarkerSeekToBeginning bad m faulted exc=0x%lx", (unsigned long)g_exc);
    }

    /* R1 review #3: custom allocator reprotects *out page to PAGE_READONLY during AppCall. */
    void *out_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(out_pg != NULL, "VirtualAlloc out_pg");
    if (out_pg) {
        g_pss_reprot_page = out_pg;
        g_pss_free_hits = 0;
        PSS_ALLOC_ ral = { NULL, pss_reprot_alloc, pss_count_free };
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            r = pCreate(&ral, (void **)out_pg);
            g_armed = 0;
            CHECK(r == ERROR_INVALID_PARAMETER && g_pss_free_hits == 1,
                  "R1#3: PssWalkMarkerCreate RO out after alloc expected 87+freed, got r=%lu frees=%d",
                  (unsigned long)r, g_pss_free_hits);
        } else {
            CHECK(0, "R1#3: PssWalkMarkerCreate RO out after alloc faulted exc=0x%lx", (unsigned long)g_exc);
        }
        g_pss_reprot_page = NULL;
        VirtualFree(out_pg, 0, MEM_RELEASE);
    }

    /* R1 review #1: PssWalkSnapshot with unaligned custom marker + bad/RO marker. */
    DWORD (WINAPI *pCap)(HANDLE, DWORD, DWORD, HANDLE *) =
        (DWORD (WINAPI *)(HANDLE, DWORD, DWORD, HANDLE *))GetProcAddress(k32, "PssCaptureSnapshot");
    DWORD (WINAPI *pWalk)(HANDLE, DWORD, void *, void *, DWORD) =
        (DWORD (WINAPI *)(HANDLE, DWORD, void *, void *, DWORD))GetProcAddress(k32, "PssWalkSnapshot");
    DWORD (WINAPI *pFreeSnap)(HANDLE, HANDLE) =
        (DWORD (WINAPI *)(HANDLE, HANDLE))GetProcAddress(k32, "PssFreeSnapshot");
    CHECK(pCap && pWalk && pFreeSnap, "resolve PssCaptureSnapshot/PssWalkSnapshot/PssFreeSnapshot");
    if (pCap && pWalk && pFreeSnap) {
        HANDLE snap = NULL;
        r = pCap(GetCurrentProcess(), 0x80u /* PSS_CAPTURE_THREADS */, 0, &snap);
        CHECK(r == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot threads r=%lu", (unsigned long)r);
        if (snap) {
            BYTE entry[256];
            /* Bad and RO markers must fail cleanly without faulting. */
            if (setjmp(g_jb) == 0) {
                g_armed = 1;
                r = pWalk(snap, 3 /* PSS_WALK_THREADS */, bad, entry, sizeof entry);
                g_armed = 0;
                CHECK(r == ERROR_INVALID_PARAMETER, "R1#1: PssWalkSnapshot bad marker expected 87, got %lu", (unsigned long)r);
            } else {
                CHECK(0, "R1#1: PssWalkSnapshot bad marker faulted exc=0x%lx", (unsigned long)g_exc);
            }
            if (ro) {
                if (setjmp(g_jb) == 0) {
                    g_armed = 1;
                    r = pWalk(snap, 3, ro, entry, sizeof entry);
                    g_armed = 0;
                    CHECK(r == ERROR_INVALID_PARAMETER, "R1#1: PssWalkSnapshot RO marker expected 87, got %lu", (unsigned long)r);
                } else {
                    CHECK(0, "R1#1: PssWalkSnapshot RO marker faulted exc=0x%lx", (unsigned long)g_exc);
                }
            }
            /* Unaligned custom marker (buf + 1) must walk threads cleanly via tt_peek_copy/tt_poke_copy. */
            BYTE ubuf[128];
            g_pss_ret_ptr = ubuf + 1;
            void *umk = NULL;
            CHECK(pCreate(&al, &umk) == ERROR_SUCCESS && umk == (void *)(ubuf + 1),
                  "R1#1: PssWalkMarkerCreate unaligned custom marker");
            if (umk) {
                r = pWalk(snap, 3, umk, entry, sizeof entry);
                ULONG_PTR upos = 0;
                CHECK(r == ERROR_SUCCESS && pGet(umk, &upos) == ERROR_SUCCESS && upos == 1,
                      "R1#1: PssWalkSnapshot unaligned marker r=%lu pos=%lu", (unsigned long)r, (unsigned long)upos);
                pFree(umk);
            }
            pFreeSnap(GetCurrentProcess(), snap);
        }
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* 3. S131-OPEN-4: RtlImageDirectoryEntryToData leaves *Size untouched on OOB dir */
static void test_rtl_imagedir_oob(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *(WINAPI *pDir)(PVOID, BOOLEAN, USHORT, PULONG) =
        (void *(WINAPI *)(PVOID, BOOLEAN, USHORT, PULONG))GetProcAddress(nt, "RtlImageDirectoryEntryToData");
    CHECK(pDir != NULL, "resolve RtlImageDirectoryEntryToData");
    if (!pDir) return;

    HMODULE self = GetModuleHandleW(NULL);
    ULONG sz = 0xDEADBEEFu;
    void *res = pDir(self, TRUE, 99, &sz);
    CHECK(res == NULL && sz == 0xDEADBEEFu,
          "S131-OPEN-4: OOB dir=99 must leave *Size untouched (0xDEADBEEF), got res=%p sz=0x%lx", res, (unsigned long)sz);

    /* Non-PE base still zeroes *Size (game_p0_563:523). */
    char not_pe[256];
    memset(not_pe, 'X', sizeof not_pe);
    sz = 0xCAFEBABEu;
    res = pDir(not_pe, TRUE, 2, &sz);
    CHECK(res == NULL && sz == 0, "non-PE base zeroes *Size, got sz=0x%lx", (unsigned long)sz);

    /* Valid directory sets *Size > 0. */
    sz = 0;
    res = pDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz);
    CHECK(res != NULL && sz > 0, "valid import dir sets *Size > 0");
}

/* 4. S131-OPEN-7: IdnToAscii / IdnToUnicode with empty NUL-terminated string -> 0 + ERROR_INVALID_NAME(123) */
static void test_normaliz_idn_empty(void)
{
    HMODULE nrm = LoadLibraryA("normaliz.dll");
    CHECK(nrm != NULL, "load normaliz.dll");
    if (!nrm) return;
    int (WINAPI *pAsc)(DWORD, LPCWSTR, int, LPWSTR, int) =
        (int (WINAPI *)(DWORD, LPCWSTR, int, LPWSTR, int))GetProcAddress(nrm, "IdnToAscii");
    int (WINAPI *pUni)(DWORD, LPCWSTR, int, LPWSTR, int) =
        (int (WINAPI *)(DWORD, LPCWSTR, int, LPWSTR, int))GetProcAddress(nrm, "IdnToUnicode");
    CHECK(pAsc && pUni, "resolve IdnToAscii/IdnToUnicode");
    if (!pAsc || !pUni) return;

    WCHAR out[64];
    SetLastError(0);
    int r = pAsc(0, L"", -1, out, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_NAME,
          "S131-OPEN-7: IdnToAscii(L\"\", -1) expected 0/123, got %d/%lu", r, (unsigned long)GetLastError());

    SetLastError(0);
    r = pUni(0, L"", -1, out, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_NAME,
          "S131-OPEN-7: IdnToUnicode(L\"\", -1) expected 0/123, got %d/%lu", r, (unsigned long)GetLastError());

    SetLastError(0);
    r = pAsc(0, L"", 1, out, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_NAME,
          "S131-OPEN-7: IdnToAscii(L\"\\0\", 1) expected 0/123, got %d/%lu", r, (unsigned long)GetLastError());

    SetLastError(0);
    r = pUni(0, L"", 1, out, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_NAME,
          "S131-OPEN-7: IdnToUnicode(L\"\\0\", 1) expected 0/123, got %d/%lu", r, (unsigned long)GetLastError());
}

/* 5. Push 165 Group S1 + SIB-MSIAPI-UNPROBED-STR: MSI handle-before-probe precedence + valid-handle bad ptr probes */
static void test_msi_handle_precedence(const WCHAR *dir)
{
    void *bad = (void *)(ULONG_PTR)0x40;
    DWORD tmp = 0;

    /* Invalid handle + unmapped pointers -> ERROR_INVALID_HANDLE (6) */
    CHECK(MsiDatabaseOpenViewW(16, (const WCHAR *)bad, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiDatabaseOpenViewW(16, bad, bad) -> 6");
    CHECK(MsiDatabaseOpenViewA(16, (const char *)bad, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiDatabaseOpenViewA(16, bad, bad) -> 6");
    CHECK(MsiDatabaseOpenViewW(0, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "MsiDatabaseOpenViewW(0, NULL, NULL) -> 87");
    CHECK(MsiDatabaseOpenViewA(0, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "MsiDatabaseOpenViewA(0, NULL, NULL) -> 87");

    CHECK(MsiDatabaseGetPrimaryKeysW(16, (const WCHAR *)bad, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiDatabaseGetPrimaryKeysW(16, bad, bad) -> 6");
    CHECK(MsiDatabaseGetPrimaryKeysA(16, (const char *)bad, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiDatabaseGetPrimaryKeysA(16, bad, bad) -> 6");
    CHECK(MsiDatabaseGetPrimaryKeysW(0, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "MsiDatabaseGetPrimaryKeysW(0, NULL, NULL) -> 87");

    CHECK(MsiRecordSetStreamW(16, 1, (const WCHAR *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiRecordSetStreamW(16, 1, bad) -> 6");
    CHECK(MsiRecordSetStreamA(16, 1, (const char *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiRecordSetStreamA(16, 1, bad) -> 6");

    CHECK(MsiGetSummaryInformationW(16, (const WCHAR *)bad, 0, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiGetSummaryInformationW(16, bad, 0, bad) -> 6");
    CHECK(MsiGetSummaryInformationA(16, (const char *)bad, 0, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiGetSummaryInformationA(16, bad, 0, bad) -> 6");
    CHECK(MsiGetSummaryInformationW(0, NULL, 0, NULL) == ERROR_INVALID_PARAMETER,
          "MsiGetSummaryInformationW(0, NULL, 0, NULL) -> 87");
    CHECK(MsiGetSummaryInformationW(0, (const WCHAR *)bad, 0, &tmp) == ERROR_INVALID_PARAMETER,
          "MsiGetSummaryInformationW(0, bad, 0, &tmp) -> 87");
    CHECK(MsiGetSummaryInformationA(0, (const char *)bad, 0, &tmp) == ERROR_INVALID_PARAMETER,
          "MsiGetSummaryInformationA(0, bad, 0, &tmp) -> 87");

    CHECK(MsiRecordReadStream(16, 1, NULL, (DWORD *)bad) == ERROR_INVALID_HANDLE,
          "Group S1: MsiRecordReadStream(16, 1, NULL, bad) -> 6");
    CHECK(MsiRecordReadStream(0, 1, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "MsiRecordReadStream(0, 1, NULL, NULL) -> 87");

    /* Valid handle + unmapped string / out pointer -> ERROR_INVALID_PARAMETER (87), never AV */
    WCHAR dbp[MAX_PATH];
    swprintf(dbp, MAX_PATH, L"%ls\\test_s1.msi", dir);
    MSIHANDLE hdb = 0;
    CHECK(MsiOpenDatabaseW((const WCHAR *)bad, (LPCWSTR)MSIDBOPEN_READONLY, &hdb) == ERROR_INVALID_PARAMETER,
          "MsiOpenDatabaseW(bad path) -> 87");
    CHECK(MsiOpenDatabaseA((const char *)bad, (LPCSTR)MSIDBOPEN_READONLY, &hdb) == ERROR_INVALID_PARAMETER,
          "MsiOpenDatabaseA(bad path) -> 87");
    CHECK(MsiOpenDatabaseW(dbp, (const WCHAR *)bad, &hdb) == ERROR_INVALID_PARAMETER,
          "MsiOpenDatabaseW(bad persist) -> 87");
    CHECK(MsiOpenDatabaseW(dbp, (LPCWSTR)MSIDBOPEN_CREATE, (MSIHANDLE *)bad) == ERROR_INVALID_PARAMETER,
          "MsiOpenDatabaseW(bad ph) -> 87");

    UINT r = MsiOpenDatabaseW(dbp, (LPCWSTR)MSIDBOPEN_CREATE, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW CREATE r=%u", r);
    if (hdb) {
        MSIHANDLE hv = 0;
        CHECK(MsiDatabaseOpenViewW(hdb, (const WCHAR *)bad, &hv) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseOpenViewW(valid, bad q, &hv) -> 87");
        CHECK(MsiDatabaseOpenViewA(hdb, (const char *)bad, &hv) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseOpenViewA(valid, bad q, &hv) -> 87");
        CHECK(MsiDatabaseOpenViewW(hdb, L"SELECT * FROM `_Tables`", (MSIHANDLE *)bad) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseOpenViewW(valid, q, bad ph) -> 87");
        CHECK(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `_Tables`", (MSIHANDLE *)bad) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseOpenViewA(valid, q, bad ph) -> 87");
        CHECK(MsiDatabaseGetPrimaryKeysW(hdb, (const WCHAR *)bad, &hv) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseGetPrimaryKeysW(valid, bad table) -> 87");
        CHECK(MsiDatabaseGetPrimaryKeysA(hdb, (const char *)bad, &hv) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseGetPrimaryKeysA(valid, bad table) -> 87");
        CHECK(MsiDatabaseGetPrimaryKeysW(hdb, L"T", (MSIHANDLE *)bad) == ERROR_INVALID_PARAMETER,
              "MsiDatabaseGetPrimaryKeysW(valid, T, bad phrec) -> 87");
        CHECK(MsiGetSummaryInformationW(hdb, NULL, 0, (MSIHANDLE *)bad) == ERROR_INVALID_PARAMETER,
              "MsiGetSummaryInformationW(valid, NULL, 0, bad ph) -> 87");
        MsiCloseHandle(hdb);
    }
    MSIHANDLE hrec = MsiCreateRecord(2);
    CHECK(hrec != 0, "MsiCreateRecord");
    if (hrec) {
        CHECK(MsiRecordSetStreamW(hrec, 1, (const WCHAR *)bad) == ERROR_INVALID_PARAMETER,
              "MsiRecordSetStreamW(valid, 1, bad path) -> 87");
        CHECK(MsiRecordSetStreamA(hrec, 1, (const char *)bad) == ERROR_INVALID_PARAMETER,
              "MsiRecordSetStreamA(valid, 1, bad path) -> 87");
        CHECK(MsiRecordReadStream(hrec, 1, NULL, (DWORD *)bad) == ERROR_INVALID_PARAMETER,
              "MsiRecordReadStream(valid, 1, NULL, bad len) -> 87");
        MsiCloseHandle(hrec);
    }
    DeleteFileW(dbp);
}

/* 6. H21-S1-41: Named pipe message-mode partial read (exercises fallible pkt_pay allocation) */
static void test_pipe_msg_partial_read(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_s131_h21_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "connect named pipe client");
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD mode = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(cli, &mode, NULL, NULL);
        char msg[256];
        for (int i = 0; i < 256; i++) msg[i] = (char)(i ^ 0x5A);
        DWORD wr = 0;
        CHECK(WriteFile(srv, msg, sizeof msg, &wr, NULL) && wr == sizeof msg, "WriteFile 256B msg");
        char part1[64], part2[256];
        DWORD rd1 = 0, rd2 = 0;
        SetLastError(0);
        BOOL ok1 = ReadFile(cli, part1, sizeof part1, &rd1, NULL);
        CHECK(!ok1 && GetLastError() == ERROR_MORE_DATA && rd1 == 64 && !memcmp(part1, msg, 64),
              "H21-S1-41: partial msg ReadFile expected MORE_DATA+64B, got ok=%d gle=%lu rd=%lu",
              ok1, (unsigned long)GetLastError(), (unsigned long)rd1);
        BOOL ok2 = ReadFile(cli, part2, sizeof part2, &rd2, NULL);
        CHECK(ok2 && rd2 == 192 && !memcmp(part2, msg + 64, 192),
              "H21-S1-41: remainder msg ReadFile expected 192B, got ok=%d rd=%lu", ok2, (unsigned long)rd2);
        CloseHandle(cli);
    }
    CloseHandle(srv);
}

/* 7. H21-S1-43: FindFirstFileNameW deep hardlink (> old MAX_DEPTH=32) + tight stack frame */
static void test_k32more_deep_hardlink(const WCHAR *dir)
{
    WCHAR paths[36][MAX_PATH];
    swprintf(paths[0], MAX_PATH, L"%ls\\d0", dir);
    CreateDirectoryW(paths[0], NULL);
    for (int i = 1; i < 36; i++) {
        swprintf(paths[i], MAX_PATH, L"%ls\\a", paths[i - 1]);
        CreateDirectoryW(paths[i], NULL);
    }
    WCHAR f1[MAX_PATH], f2[MAX_PATH];
    swprintf(f1, MAX_PATH, L"%ls\\top.txt", paths[0]);
    swprintf(f2, MAX_PATH, L"%ls\\deep.txt", paths[35]);
    HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create top.txt");
    if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "hl", 2, &wr, NULL); CloseHandle(h); }
    CHECK(CreateHardLinkW(f2, f1, NULL), "CreateHardLinkW at depth 35");

    DWORD len = MAX_PATH;
    WCHAR name[MAX_PATH];
    int found = 0;
    HANDLE hf = FindFirstFileNameW(f1, 0, &len, name);
    if (hf != INVALID_HANDLE_VALUE) {
        found++;
        for (;;) {
            len = MAX_PATH;
            if (!FindNextFileNameW(hf, &len, name)) break;
            found++;
        }
        FindClose(hf);
    }
    CHECK(found == 2, "H21-S1-43: FindFirstFileNameW depth 35 expected 2 links, got %d", found);

    DeleteFileW(f2);
    DeleteFileW(f1);
    for (int i = 35; i >= 0; i--) RemoveDirectoryW(paths[i]);
}

/* 8. H21-S1-18: Get/SetVDMCurrentDirectories SSO-edge (16..29 chars) & huge cch safety */
static void test_vdm_dirs(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pSet)(DWORD, const char *) =
        (BOOL (WINAPI *)(DWORD, const char *))GetProcAddress(k32, "SetVDMCurrentDirectories");
    DWORD (WINAPI *pGet)(DWORD, char *) =
        (DWORD (WINAPI *)(DWORD, char *))GetProcAddress(k32, "GetVDMCurrentDirectories");
    CHECK(pSet && pGet, "resolve Get/SetVDMCurrentDirectories");
    if (!pSet || !pGet) return;

    const char sso20[] = "C=C:\\short_dir_20ch\0"; /* 20 bytes: 15 < 20 < 30 */
    CHECK(pSet(20, sso20), "H21-S1-18: SetVDMCurrentDirectories 20B");
    char buf[64];
    memset(buf, 0xCC, sizeof buf);
    DWORD got = pGet(sizeof buf, buf);
    CHECK(got == 20 && !memcmp(buf, sso20, 20), "H21-S1-18: GetVDMCurrentDirectories 20B got=%lu", (unsigned long)got);

    /* Unmapped huge cch (>= 0x80000000 on i386) must fail cleanly without length_error abort. */
    SetLastError(0);
    CHECK(!pSet(0x80000000u, (const char *)(ULONG_PTR)0x40) && GetLastError() == ERROR_NOACCESS,
          "H21-S1-18: SetVDMCurrentDirectories huge bad ptr -> NOACCESS");
}

/* 9. H21-S1-19: kernelbase StateContainer & StateAtom Value writes (try_shared<TryBuf>) */
static void test_kernelbase_state_values(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    if (!kb) return;
    HANDLE (WINAPI *pOpen)(LPCWSTR, LPCWSTR) = (HANDLE (WINAPI *)(LPCWSTR, LPCWSTR))GetProcAddress(kb, "OpenStateExplicit");
    BOOL   (WINAPI *pClose)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "CloseState");
    HANDLE (WINAPI *pCreateCtr)(HANDLE, DWORD, LPCWSTR, DWORD) =
        (HANDLE (WINAPI *)(HANDLE, DWORD, LPCWSTR, DWORD))GetProcAddress(kb, "CreateStateContainer");
    BOOL   (WINAPI *pCloseCtr)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "CloseStateContainer");
    BOOL   (WINAPI *pWriteVal)(HANDLE, LPCWSTR, DWORD, const void *, UINT32, DWORD) =
        (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD, const void *, UINT32, DWORD))GetProcAddress(kb, "WriteStateContainerValue");
    BOOL   (WINAPI *pReadVal)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *) =
        (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *))GetProcAddress(kb, "ReadStateContainerValue");
    HANDLE (WINAPI *pCreateAtom)(HANDLE, LPCWSTR) =
        (HANDLE (WINAPI *)(HANDLE, LPCWSTR))GetProcAddress(kb, "CreateStateAtom");
    BOOL   (WINAPI *pCloseAtom)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "CloseStateAtom");
    BOOL   (WINAPI *pWriteAtom)(HANDLE, LPCWSTR, DWORD, const void *, UINT32) =
        (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD, const void *, UINT32))GetProcAddress(kb, "WriteStateAtomValue");
    BOOL   (WINAPI *pReadAtom)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *) =
        (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *))GetProcAddress(kb, "ReadStateAtomValue");
    CHECK(pOpen && pClose && pCreateCtr && pCloseCtr && pWriteVal && pReadVal &&
          pCreateAtom && pCloseAtom && pWriteAtom && pReadAtom, "resolve kernelbase state APIs");
    if (!pOpen || !pCreateCtr || !pWriteVal || !pReadVal || !pCreateAtom || !pWriteAtom || !pReadAtom) return;

    HANDLE st = pOpen(NULL, L"Titania.S131H21Test_1234567890abc");
    CHECK(st != NULL, "OpenStateExplicit");
    if (!st) return;
    HANDLE ctr = pCreateCtr(st, 1 /* LOCAL */, L"Sub", 1);
    CHECK(ctr != NULL, "CreateStateContainer");
    if (ctr) {
        const BYTE val[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(pWriteVal(ctr, L"k1", 12, val, sizeof val, 0), "H21-S1-19: WriteStateContainerValue");
        BYTE out[16] = {0};
        DWORD vt = 0; UINT32 sz = sizeof out;
        pReadVal(ctr, L"k1", &vt, out, &sz);
        CHECK(vt == 12 && sz == 8 && !memcmp(out, val, 8),
              "H21-S1-19: ReadStateContainerValue roundtrip");
        HANDLE at = pCreateAtom(ctr, L"Atom1");
        CHECK(at != NULL, "CreateStateAtom");
        if (at) {
            const BYTE aval[6] = { 9, 8, 7, 6, 5, 4 };
            CHECK(pWriteAtom(at, L"a1", 12, aval, sizeof aval), "H21-S1-19: WriteStateAtomValue");
            BYTE aout[16] = {0};
            DWORD avt = 0; UINT32 asz = sizeof aout;
            CHECK(pReadAtom(at, L"a1", &avt, aout, &asz) && avt == 12 && asz == 6 && !memcmp(aout, aval, 6),
                  "H21-S1-19: ReadStateAtomValue roundtrip");
            pCloseAtom(at);
        }
        pCloseCtr(ctr);
    }
    pClose(st);
}

/* 10. H21-S1-23: NtTranslateFilePath > 1 MiB (artificial cap removed) */
typedef struct {
    ULONG Version;
    ULONG Length;
    ULONG Type;
    BYTE  FilePath[1];
} FILE_PATH_;

static void test_sysadmin_over_1mb(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pTfp)(const void *, ULONG, void *, ULONG *) =
        (NTSTATUS (WINAPI *)(const void *, ULONG, void *, ULONG *))GetProcAddress(nt, "NtTranslateFilePath");
    NTSTATUS (WINAPI *pAdj)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN) =
        (NTSTATUS (WINAPI *)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN))GetProcAddress(nt, "RtlAdjustPrivilege");
    CHECK(pTfp != NULL && pAdj != NULL, "resolve NtTranslateFilePath/RtlAdjustPrivilege");
    if (!pTfp || !pAdj) return;
    BOOLEAN was_priv = FALSE;
    pAdj(22 /* SeSystemEnvironmentPrivilege */, TRUE, FALSE, &was_priv);

    const ULONG big_len = (1u << 20) + 4096u; /* > old 1 MiB artificial cap */
    BYTE *fpb = (BYTE *)VirtualAlloc(NULL, big_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(fpb != NULL, "VirtualAlloc big FILE_PATH");
    if (!fpb) return;
    FILE_PATH_ *fp = (FILE_PATH_ *)fpb;
    fp->Version = 1;
    fp->Length = big_len;
    fp->Type = 3;
    memcpy(fp->FilePath, L"\\big\0", 10);

    ULONG olen = 4;
    BYTE small_out[16];
    NTSTATUS st = pTfp(fp, 3, small_out, &olen);
    CHECK(st == (NTSTATUS)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */ && olen == big_len,
          "H21-S1-23: NtTranslateFilePath(>1MiB) expected 0xC0000023+len=%lu, got 0x%08lx olen=%lu",
          (unsigned long)big_len, (unsigned long)st, (unsigned long)olen);
    VirtualFree(fpb, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, guard_veh);
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"tt_s131_h21_w1");

    test_misc_deviceioctl_and_sparse(dir);
    test_k32ext_symlink_and_pss(dir);
    test_rtl_imagedir_oob();
    test_normaliz_idn_empty();
    test_msi_handle_precedence(dir);
    test_pipe_msg_partial_read();
    test_k32more_deep_hardlink(dir);
    test_vdm_dirs();
    test_kernelbase_state_values();
    test_sysadmin_over_1mb();

    RemoveDirectoryW(dir);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_S131_H21_MISC_W1_1440 FAILED (%d/%d checks)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_S131_H21_MISC_W1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
