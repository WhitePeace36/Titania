/*
 * Bug Hunt 33 P1/P2 Wave 8 regression test (w1440-h33-p1-eintr-sat-sc):
 *   1. H33-AV-03: p3_kernel_sat VssSnapshotSetDescImpl GetSnapshotCount/GetOriginalSnapshotCount/GetAttributes
 *      with valid, NULL, PAGE_READONLY, PAGE_NOACCESS outputs (no host fault / non-recursive lock deadlock).
 *   2. H33-AV-07 + H33-CIO-07: p3_kernel_sat CreateVirtualDisk / OpenVirtualDisk NULL/PAGE_READONLY/PAGE_NOACCESS
 *      and concurrent VirtualProtect handle-writeback rollback (zero handle leaks) + CompactVirtualDisk.
 *   3. H33-SC-08: p4_tail_w1 winbrand BrandingFormatStringForEdition single-pass O(N) token replacement
 *      (all 5 tokens, non-recursive edition, 30K-char linear timing).
 *   4. H33-CONT-14: dnsapi DnsApiAlloc/AllocZero/Realloc/Free lock-free default fast path + DnsApiHeapReset
 *      custom allocator transition & reset-before-free count tracking.
 *   5. H33-CIO-08: rasapi32 RasConnectionNotificationW watcher setup + cleanup.
 *   6. H33-SC-10: proclist Toolhelp32 process snapshot includes current PID.
 *   7. H33-CIO-07: misc FSCTL_SET_ZERO_DATA on sparse file.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. p3_kernel_sat: VssSnapshotSetDescImpl (H33-AV-03)
 * ============================================================================ */
typedef struct IVssSnapSetDesc IVssSnapSetDesc;
typedef struct IVssSnapSetDescVtbl {
    HRESULT (WINAPI *QueryInterface)(IVssSnapSetDesc *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IVssSnapSetDesc *);
    ULONG   (WINAPI *Release)(IVssSnapSetDesc *);
    HRESULT (WINAPI *GetSnapshotSetId)(IVssSnapSetDesc *, GUID *);
    HRESULT (WINAPI *GetDescription)(IVssSnapSetDesc *, const WCHAR **);
    HRESULT (WINAPI *GetContext)(IVssSnapSetDesc *, LONG *);
    HRESULT (WINAPI *GetSnapshotCount)(IVssSnapSetDesc *, UINT *);
    HRESULT (WINAPI *GetSnapshotDescription)(IVssSnapSetDesc *, UINT, void **);
    HRESULT (WINAPI *AddSnapshotDescription)(IVssSnapSetDesc *, GUID, GUID);
    HRESULT (WINAPI *DeleteSnapshotDescription)(IVssSnapSetDesc *, GUID);
    HRESULT (WINAPI *SaveAsXML)(IVssSnapSetDesc *, WCHAR **);
    HRESULT (WINAPI *GetOriginalSnapshotCount)(IVssSnapSetDesc *, LONG *);
    HRESULT (WINAPI *SetOriginalSnapshotCount)(IVssSnapSetDesc *, LONG);
    HRESULT (WINAPI *GetAttributes)(IVssSnapSetDesc *, LONG *);
    HRESULT (WINAPI *SetAttributes)(IVssSnapSetDesc *, LONG);
} IVssSnapSetDescVtbl;

struct IVssSnapSetDesc {
    const IVssSnapSetDescVtbl *lpVtbl;
};

static void test_vss_snapshot_set_desc(void *ro_page, void *na_page)
{
    HMODULE h = LoadLibraryA("vssapi.dll");
    CHECK(h != NULL, "LoadLibrary(vssapi.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_CreateDesc)(GUID, LONG, IVssSnapSetDesc **);
#ifdef _WIN64
    const char *sym = "?CreateVssSnapshotSetDescription@@YAJU_GUID@@JPEAPEAVIVssSnapshotSetDescription@@@Z";
#else
    const char *sym = "?CreateVssSnapshotSetDescription@@YGJU_GUID@@JPAPAVIVssSnapshotSetDescription@@@Z";
#endif
    pfn_CreateDesc fn = (pfn_CreateDesc)(void *)GetProcAddress(h, sym);
    CHECK(fn != NULL, "GetProcAddress(CreateVssSnapshotSetDescription)");
    if (!fn) return;

    GUID gid = { 0x11223344u, 0x5566u, 0x7788u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID s1  = { 0xaabbccddu, 0x1122u, 0x3344u, { 8, 7, 6, 5, 4, 3, 2, 1 } };
    GUID p1  = { 0x55667788u, 0x99aau, 0xbbccu, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    IVssSnapSetDesc *desc = NULL;
    HRESULT hr = fn(gid, 3, &desc);
    CHECK(hr == S_OK && desc != NULL, "CreateVssSnapshotSetDescription hr=0x%08lx", (unsigned long)hr);
    if (!desc) return;

    CHECK(desc->lpVtbl->AddSnapshotDescription(desc, s1, p1) == S_OK, "AddSnapshotDescription");
    CHECK(desc->lpVtbl->SetOriginalSnapshotCount(desc, 7) == S_OK, "SetOriginalSnapshotCount");
    CHECK(desc->lpVtbl->SetAttributes(desc, 0x42) == S_OK, "SetAttributes");

    UINT cnt = 0;
    LONG orig = 0, attrs = 0;
    CHECK(desc->lpVtbl->GetSnapshotCount(desc, &cnt) == S_OK && cnt == 1u, "GetSnapshotCount valid");
    CHECK(desc->lpVtbl->GetOriginalSnapshotCount(desc, &orig) == S_OK && orig == 7, "GetOriginalSnapshotCount valid");
    CHECK(desc->lpVtbl->GetAttributes(desc, &attrs) == S_OK && attrs == 0x42, "GetAttributes valid");

    /* NULL, PAGE_READONLY, PAGE_NOACCESS must return E_INVALIDARG without faulting or deadlocking mu_. */
    CHECK(desc->lpVtbl->GetSnapshotCount(desc, NULL) == E_INVALIDARG, "GetSnapshotCount NULL");
    CHECK(desc->lpVtbl->GetSnapshotCount(desc, (UINT *)ro_page) == E_INVALIDARG, "GetSnapshotCount RO");
    CHECK(desc->lpVtbl->GetSnapshotCount(desc, (UINT *)na_page) == E_INVALIDARG, "GetSnapshotCount NA");

    CHECK(desc->lpVtbl->GetOriginalSnapshotCount(desc, NULL) == E_INVALIDARG, "GetOriginalSnapshotCount NULL");
    CHECK(desc->lpVtbl->GetOriginalSnapshotCount(desc, (LONG *)ro_page) == E_INVALIDARG, "GetOriginalSnapshotCount RO");
    CHECK(desc->lpVtbl->GetOriginalSnapshotCount(desc, (LONG *)na_page) == E_INVALIDARG, "GetOriginalSnapshotCount NA");

    CHECK(desc->lpVtbl->GetAttributes(desc, NULL) == E_INVALIDARG, "GetAttributes NULL");
    CHECK(desc->lpVtbl->GetAttributes(desc, (LONG *)ro_page) == E_INVALIDARG, "GetAttributes RO");
    CHECK(desc->lpVtbl->GetAttributes(desc, (LONG *)na_page) == E_INVALIDARG, "GetAttributes NA");

    /* Verify mu_ is still unlocked and functional after invalid-pointer calls. */
    cnt = 0; orig = 0; attrs = 0;
    CHECK(desc->lpVtbl->GetSnapshotCount(desc, &cnt) == S_OK && cnt == 1u, "GetSnapshotCount post-fault");
    CHECK(desc->lpVtbl->GetOriginalSnapshotCount(desc, &orig) == S_OK && orig == 7, "GetOriginalSnapshotCount post-fault");
    CHECK(desc->lpVtbl->GetAttributes(desc, &attrs) == S_OK && attrs == 0x42, "GetAttributes post-fault");

    desc->lpVtbl->Release(desc);
}

/* ============================================================================
 * 2. p3_kernel_sat: virtdisk handle rollback & compact (H33-AV-07, H33-CIO-07)
 * ============================================================================ */
typedef struct {
    ULONG DeviceId;
    GUID  VendorId;
} VST_;

typedef struct {
    DWORD     Version;
    DWORD     Reserved;
    GUID      UniqueId;
    ULONGLONG MaximumSize;
    ULONG     BlockSizeInBytes;
    ULONG     SectorSizeInBytes;
    const WCHAR *ParentPath;
    const WCHAR *SourcePath;
} CREATE_VD_V1_;

typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_race_thread(LPVOID arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_virtdisk(void *ro_page, void *na_page)
{
    HMODULE h = LoadLibraryA("virtdisk.dll");
    CHECK(h != NULL, "LoadLibrary(virtdisk.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pfn_CreateVD)(VST_ *, const WCHAR *, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *pfn_OpenVD)(VST_ *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *pfn_CompactVD)(HANDLE, DWORD, void *, void *);
    pfn_CreateVD  fCreate  = (pfn_CreateVD)(void *)GetProcAddress(h, "CreateVirtualDisk");
    pfn_OpenVD    fOpen    = (pfn_OpenVD)(void *)GetProcAddress(h, "OpenVirtualDisk");
    pfn_CompactVD fCompact = (pfn_CompactVD)(void *)GetProcAddress(h, "CompactVirtualDisk");
    CHECK(fCreate && fOpen && fCompact, "virtdisk exports");
    if (!fCreate || !fOpen || !fCompact) return;

    WCHAR tmpdir[MAX_PATH], vdpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(vdpath, L"%sh33_vd_%lu.vhd", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(vdpath);

    VST_ vst;
    memset(&vst, 0, sizeof(vst));
    vst.DeviceId = 2; /* VHD */

    CREATE_VD_V1_ cp;
    memset(&cp, 0, sizeof(cp));
    cp.Version = 1;
    cp.MaximumSize = 65536ULL;
    cp.SectorSizeInBytes = 512u;

    /* Invalid out handle pointers must fail cleanly before creating any file or leaking handles. */
    CHECK(fCreate(&vst, vdpath, 0, NULL, 0, 0, &cp, NULL, NULL) == ERROR_INVALID_PARAMETER, "CreateVirtualDisk NULL");
    CHECK(fCreate(&vst, vdpath, 0, NULL, 0, 0, &cp, NULL, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER, "CreateVirtualDisk RO");
    CHECK(fCreate(&vst, vdpath, 0, NULL, 0, 0, &cp, NULL, (HANDLE *)na_page) == ERROR_INVALID_PARAMETER, "CreateVirtualDisk NA");

    HANDLE hvd = INVALID_HANDLE_VALUE;
    DWORD r = fCreate(&vst, vdpath, 0, NULL, 0, 0, &cp, NULL, &hvd);
    CHECK(r == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE && hvd != NULL, "CreateVirtualDisk valid r=%lu", (unsigned long)r);
    if (r == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE) {
        CHECK(fCompact(hvd, 0, NULL, NULL) == ERROR_SUCCESS, "CompactVirtualDisk");
        CHECK(CloseHandle(hvd), "CloseHandle(created vhd)");
    }

    CHECK(fOpen(&vst, vdpath, 0, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "OpenVirtualDisk NULL");
    CHECK(fOpen(&vst, vdpath, 0, 0, NULL, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER, "OpenVirtualDisk RO");
    CHECK(fOpen(&vst, vdpath, 0, 0, NULL, (HANDLE *)na_page) == ERROR_INVALID_PARAMETER, "OpenVirtualDisk NA");

    /* Race VirtualProtect(RO<->RW) on *handle during OpenVirtualDisk and verify zero handle leak. */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        DWORD hcount_before = 0, hcount_after = 0;
        GetProcessHandleCount(GetCurrentProcess(), &hcount_before);

        ProtRaceCtx rctx;
        rctx.page = race_page;
        rctx.stop = 0;
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_race_thread");
        for (int i = 0; i < 64; i++) {
            HANDLE *slot = (HANDLE *)race_page;
            DWORD or = fOpen(&vst, vdpath, 0, 0, NULL, slot);
            if (or == ERROR_SUCCESS) {
                HANDLE got = *slot;
                CHECK(got != NULL && got != INVALID_HANDLE_VALUE, "OpenVirtualDisk race valid handle");
                if (got && got != INVALID_HANDLE_VALUE) CloseHandle(got);
            } else {
                CHECK(or == ERROR_INVALID_PARAMETER || or == ERROR_NOACCESS,
                      "OpenVirtualDisk race unexpected rc=%lu", (unsigned long)or);
            }
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);

        GetProcessHandleCount(GetCurrentProcess(), &hcount_after);
        CHECK(hcount_after <= hcount_before + 1u, "OpenVirtualDisk race no handle leak (before=%lu after=%lu)",
              (unsigned long)hcount_before, (unsigned long)hcount_after);
    }

    DeleteFileW(vdpath);
}

/* ============================================================================
 * 3. p4_tail_w1: winbrand single-pass O(N) replacement (H33-SC-08)
 * ============================================================================ */
static void test_winbrand_linear(void)
{
    HMODULE h = LoadLibraryA("winbrand.dll");
    CHECK(h != NULL, "LoadLibrary(winbrand.dll)");
    if (!h) return;

    typedef LPWSTR (WINAPI *pfn_FmtEd)(LPCWSTR, LPCWSTR, DWORD);
    pfn_FmtEd fn = (pfn_FmtEd)(void *)GetProcAddress(h, "BrandingFormatStringForEdition");
    CHECK(fn != NULL, "GetProcAddress(BrandingFormatStringForEdition)");
    if (!fn) return;

    LPWSTR out = fn(L"[%WINDOWS_LONG%] [%WINDOWS_SHORT%] [%WINDOWS_PRODUCT%] [%WINDOWS_GENERIC%] [%WINDOWS_COPYRIGHT%] [%UNKNOWN%]",
                    L"Enterprise", 0);
    CHECK(out != NULL, "BrandingFormatStringForEdition basic");
    if (out) {
        const WCHAR *exp =
            L"[Microsoft Windows 11 Enterprise] [Windows 11] [Windows 11] [Windows] "
            L"[Copyright Microsoft Corporation. All rights reserved.] [%UNKNOWN%]";
        CHECK(wcscmp(out, exp) == 0, "BrandingFormatStringForEdition exact output");
        GlobalFree(out);
    }

    /* Edition containing a token must not be recursively re-expanded. */
    LPWSTR nonrec = fn(L"%WINDOWS_LONG%", L"%WINDOWS_SHORT%", 0);
    CHECK(nonrec != NULL, "BrandingFormatStringForEdition non-recursive");
    if (nonrec) {
        CHECK(wcscmp(nonrec, L"Microsoft Windows 11 %WINDOWS_SHORT%") == 0, "edition not recursively expanded");
        GlobalFree(nonrec);
    }

    /* Linear O(N) test: 1500 repetitions of %WINDOWS_COPYRIGHT% (~28.5K WCHARs -> ~79.5K WCHARs). */
    const WCHAR *tok = L"%WINDOWS_COPYRIGHT%";
    const WCHAR *rep = L"Copyright Microsoft Corporation. All rights reserved.";
    const size_t reps = 1500;
    size_t tok_len = wcslen(tok), rep_len = wcslen(rep);
    WCHAR *big = (WCHAR *)calloc(reps * tok_len + 1, sizeof(WCHAR));
    CHECK(big != NULL, "calloc big winbrand input");
    if (big) {
        for (size_t i = 0; i < reps; i++)
            memcpy(big + i * tok_len, tok, tok_len * sizeof(WCHAR));
        big[reps * tok_len] = 0;

        ULONGLONG t0 = GetTickCount64();
        LPWSTR big_out = fn(big, L"Pro", 0);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(big_out != NULL, "BrandingFormatStringForEdition 28.5K input");
        if (big_out) {
            size_t got_len = wcslen(big_out);
            CHECK(got_len == reps * rep_len, "big winbrand len=%lu exp=%lu",
                  (unsigned long)got_len, (unsigned long)(reps * rep_len));
            CHECK(wcsncmp(big_out, rep, rep_len) == 0, "big winbrand prefix");
            CHECK(got_len >= rep_len && wcscmp(big_out + got_len - rep_len, rep) == 0, "big winbrand suffix");
            CHECK(dt < 2000ULL, "big winbrand linear time (%llu ms)", (unsigned long long)dt);
            GlobalFree(big_out);
        }
        free(big);
    }
}

/* ============================================================================
 * 4. dnsapi: lock-free default fast path + custom allocator reset (H33-CONT-14)
 * ============================================================================ */
static volatile LONG g_custom_allocs = 0;
static volatile LONG g_custom_reallocs = 0;
static volatile LONG g_custom_frees = 0;

static void *WINAPI my_dns_alloc(DWORD sz)
{
    InterlockedIncrement(&g_custom_allocs);
    return HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
}

static void *WINAPI my_dns_realloc(void *p, DWORD sz)
{
    InterlockedIncrement(&g_custom_reallocs);
    return HeapReAlloc(GetProcessHeap(), 0, p, sz ? sz : 1);
}

static void WINAPI my_dns_free(void *p)
{
    InterlockedIncrement(&g_custom_frees);
    HeapFree(GetProcessHeap(), 0, p);
}

static void test_dnsapi_alloc(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary(dnsapi.dll)");
    if (!h) return;

    typedef void *(WINAPI *pfn_Alloc)(DWORD);
    typedef void *(WINAPI *pfn_Realloc)(void *, DWORD);
    typedef void  (WINAPI *pfn_Free)(void *);
    typedef void  (WINAPI *pfn_Reset)(void *, void *, void *);
    pfn_Alloc   fAlloc   = (pfn_Alloc)(void *)GetProcAddress(h, "DnsApiAlloc");
    pfn_Alloc   fAllocZ  = (pfn_Alloc)(void *)GetProcAddress(h, "DnsApiAllocZero");
    pfn_Realloc fRealloc = (pfn_Realloc)(void *)GetProcAddress(h, "DnsApiRealloc");
    pfn_Free    fFree    = (pfn_Free)(void *)GetProcAddress(h, "DnsApiFree");
    pfn_Reset   fReset   = (pfn_Reset)(void *)GetProcAddress(h, "DnsApiHeapReset");
    CHECK(fAlloc && fAllocZ && fRealloc && fFree && fReset, "dnsapi alloc exports");
    if (!fAlloc || !fAllocZ || !fRealloc || !fFree || !fReset) return;

    /* Default lock-free fast path. */
    for (int i = 0; i < 64; i++) {
        BYTE *p = (BYTE *)fAllocZ(128);
        CHECK(p != NULL && p[0] == 0 && p[127] == 0, "default DnsApiAllocZero");
        if (p) {
            p[0] = 0x5A;
            BYTE *q = (BYTE *)fRealloc(p, 256);
            CHECK(q != NULL && q[0] == 0x5A, "default DnsApiRealloc");
            fFree(q ? q : p);
        }
    }
    CHECK(g_custom_allocs == 0 && g_custom_frees == 0, "default path did not invoke custom hooks");

    /* Switch to custom allocator. */
    fReset((void *)my_dns_alloc, (void *)my_dns_realloc, (void *)my_dns_free);
    void *c1 = fAlloc(64);
    void *c2 = fAlloc(64);
    CHECK(c1 != NULL && c2 != NULL && g_custom_allocs == 2, "custom DnsApiAlloc count=%ld", (long)g_custom_allocs);
    if (c1) {
        c1 = fRealloc(c1, 192);
        CHECK(c1 != NULL && g_custom_reallocs == 1, "custom DnsApiRealloc count=%ld", (long)g_custom_reallocs);
    }

    /* Reset allocator back to default BEFORE freeing c1/c2: frees must still dispatch to my_dns_free! */
    fReset(NULL, NULL, NULL);
    void *d1 = fAlloc(32);
    CHECK(d1 != NULL && g_custom_allocs == 2, "post-reset alloc uses default path");
    fFree(d1);
    CHECK(g_custom_frees == 0, "post-reset default free uses default path");

    fFree(c1);
    fFree(c2);
    CHECK(g_custom_frees == 2, "custom blocks freed via my_dns_free after reset (got=%ld)", (long)g_custom_frees);

    /* Back to 0 custom live blocks: default fast path again. */
    void *d2 = fAlloc(48);
    CHECK(d2 != NULL, "fast path alloc after custom drain");
    fFree(d2);
    CHECK(g_custom_allocs == 2 && g_custom_frees == 2, "fast path stayed custom-free");
}

/* ============================================================================
 * 5. rasapi32 + proclist + misc FSCTL_SET_ZERO_DATA
 * ============================================================================ */
static void test_ras_proclist_misc(void)
{
    /* rasapi32 */
    HMODULE hras = LoadLibraryA("rasapi32.dll");
    CHECK(hras != NULL, "LoadLibrary(rasapi32.dll)");
    if (hras) {
        typedef DWORD (WINAPI *pfn_RasNotifyW)(HANDLE, HANDLE, DWORD);
        pfn_RasNotifyW fn = (pfn_RasNotifyW)(void *)GetProcAddress(hras, "RasConnectionNotificationW");
        CHECK(fn != NULL, "GetProcAddress(RasConnectionNotificationW)");
        if (fn) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL, "CreateEventW for rasapi32");
            if (ev) {
                DWORD rc = fn(INVALID_HANDLE_VALUE, ev, 1 /* RASCN_Connection */ | 2 /* RASCN_Disconnection */);
                CHECK(rc == ERROR_SUCCESS, "RasConnectionNotificationW rc=%lu", (unsigned long)rc);
                CloseHandle(ev);
            }
        }
    }

    /* proclist */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        memset(&pe, 0, sizeof(pe));
        pe.dwSize = sizeof(pe);
        DWORD self = GetCurrentProcessId();
        BOOL found_self = FALSE;
        for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
            if (pe.th32ProcessID == self) { found_self = TRUE; break; }
        }
        CHECK(found_self, "proclist Toolhelp32 includes self PID %lu", (unsigned long)self);
        CloseHandle(snap);
    }

    /* misc FSCTL_SET_ZERO_DATA */
    WCHAR tmpdir[MAX_PATH], spath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(spath, L"%sh33_zero_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(spath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sparse test");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD br = 0;
        CHECK(DeviceIoControl(hf, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL), "FSCTL_SET_SPARSE");
        BYTE *buf = (BYTE *)malloc(131072);
        CHECK(buf != NULL, "malloc 128K");
        if (buf) {
            memset(buf, 0xAA, 131072);
            DWORD wr = 0;
            CHECK(WriteFile(hf, buf, 131072, &wr, NULL) && wr == 131072u, "WriteFile 128K");
            FILE_ZERO_DATA_INFORMATION zdi;
            zdi.FileOffset.QuadPart = 0;
            zdi.BeyondFinalZero.QuadPart = 131072;
            CHECK(DeviceIoControl(hf, FSCTL_SET_ZERO_DATA, &zdi, sizeof(zdi), NULL, 0, &br, NULL), "FSCTL_SET_ZERO_DATA");
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            DWORD rd = 0;
            CHECK(ReadFile(hf, buf, 131072, &rd, NULL) && rd == 131072u, "ReadFile 128K");
            int nonzero = 0;
            for (size_t i = 0; i < 131072; i++) if (buf[i] != 0) { nonzero = 1; break; }
            CHECK(!nonzero, "FSCTL_SET_ZERO_DATA zeroed entire 128K range");
            free(buf);
        }
        CloseHandle(hf);
        DeleteFileW(spath);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc RO/NA pages");
    if (ro_page && na_page) {
        test_vss_snapshot_set_desc(ro_page, na_page);
        test_virtdisk(ro_page, na_page);
    }
    test_winbrand_linear();
    test_dnsapi_alloc();
    test_ras_proclist_misc();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H33_P1_EINTR_SAT_SC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_EINTR_SAT_SC_1440 OK\n");
    return 0;
}
